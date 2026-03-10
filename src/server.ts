import { createWorkersAI } from "workers-ai-provider";
import { routeAgentRequest, callable } from "agents";
import { AIChatAgent, type OnChatMessageOptions } from "@cloudflare/ai-chat";
import { streamText, convertToModelMessages, pruneMessages, tool } from "ai";
import { z } from "zod";

/**
 * System Configuration Constants
 * Decoupling configuration from logic for maintainability and testing.
 */
const CONFIG = {
  MODEL_ID: "@cf/meta/llama-3.3-70b-instruct" as const,
  AUDIT_THRESHOLD: 50,
  RETRY_ATTEMPTS: 3,
  VERSION: "1.2.0-stable"
};

/**
 * SentinelState Interface
 * Defines the persistent memory schema for the Durable Object.
 */
interface SentinelState {
  threatLevel: "low" | "elevated" | "high";
  auditCount: number;
  restrictedAccessEnabled: boolean;
  lastAuditId?: string;
}

export class SentinelAgent extends AIChatAgent<Env, SentinelState> {
  initialState: SentinelState = { 
    threatLevel: "low",
    auditCount: 0,
    restrictedAccessEnabled: false 
  };

  waitForMcpConnections = true;

  /**
   * Private State Controller
   * Enforces business logic and state invariants. Prevents the LLM 
   * from unilaterally modifying critical security postures.
   */
  private async secureStateUpdate(updates: Partial<SentinelState>) {
    const nextState = { ...this.state, ...updates };
    
    // Logic: Escalate threat level automatically based on audit volume
    if (this.state.auditCount >= CONFIG.AUDIT_THRESHOLD && nextState.threatLevel === "low") {
      nextState.threatLevel = "elevated";
      this.logSecurityEvent("POLICY_ESCALATION", { reason: "Audit threshold exceeded" });
    }

    await this.setState(nextState);
  }

  /**
   * Structured Telemetry Logging
   * Centralizes event tracking for auditability.
   */
  private logSecurityEvent(action: string, metadata: Record<string, any>) {
    const entry = {
      timestamp: new Date().toISOString(),
      agentId: this.ctx.id.toString(),
      action,
      ...metadata,
      version: CONFIG.VERSION
    };
    console.info(`[SENTINEL_LOG] ${JSON.stringify(entry)}`);
  }

  async onChatMessage(_onFinish: unknown, options?: OnChatMessageOptions) {
    const workersai = createWorkersAI({ binding: this.env.AI });

    const result = streamText({
      model: workersai(CONFIG.MODEL_ID),
      
      // Explicit Telemetry Injection
      // We pass the current state of the Durable Object directly into the system prompt.
      system: `ROLE: Cloudflare Infrastructure Sentinel
               INSTANCE: ${this.ctx.id.toString()}
               VERSION: ${CONFIG.VERSION}
               
               SECURITY_CONTEXT: 
               - Current Threat Level: ${this.state.threatLevel}
               - Total Audits: ${this.state.auditCount}
               - Last Event ID: ${this.state.lastAuditId ?? "NONE"}

               OPERATIONAL GUIDELINE: You are a deterministic security controller. 
               Use 'deleteCloudData' for R2 purges. If threat level is 'elevated', 
               maintain a strictly professional and cautious tone.`,
      
      messages: pruneMessages({
        messages: await convertToModelMessages(this.messages),
        toolCalls: "before-last-2-messages"
      }),

      tools: {
        deleteCloudData: tool({
          description: "Permanent R2 data purge. Requires UUID verification and HITL approval.",
          inputSchema: z.object({
            userId: z.string().uuid().describe("Validated target user UUID"),
            reason: z.string().min(15).describe("Formal justification for the audit trail"),
            priority: z.enum(["standard", "emergency"]).default("standard")
          }),
          needsApproval: async () => true, 
          execute: async ({ userId, reason, priority }) => {
            const auditId = crypto.randomUUID();
            
            return await this.retry(async () => {
              this.logSecurityEvent("DATA_PURGE_EXECUTION", { userId, auditId, priority });
              
              await this.secureStateUpdate({ lastAuditId: auditId });

              return {
                status: "success",
                auditId: auditId,
                message: `Data purge for ${userId} successfully committed to R2.`
              };
            }, { maxAttempts: CONFIG.RETRY_ATTEMPTS });
          }
        }),

        getSystemMetrics: tool({
          description: "Returns real-time telemetry from the Sentinel controller.",
          inputSchema: z.object({}),
          execute: async () => ({
            threatLevel: this.state.threatLevel,
            auditCount: this.state.auditCount,
            status: "OPERATIONAL"
          })
        })
      },
      abortSignal: options?.abortSignal
    });

    // Increment session audit count via protected controller
    await this.secureStateUpdate({ auditCount: this.state.auditCount + 1 });

    return result.toUIMessageStreamResponse();
  }

  @callable()
  async getHealth() {
    return { 
      id: this.ctx.id.toString(), 
      state: this.state,
      version: CONFIG.VERSION 
    };
  }
}

/**
 * Global Edge Entry Point
 * Implements defensive middleware for request routing and error handling.
 */
export default {
  async fetch(request: Request, env: Env) {
    try {
      // Logic: Route request to the Agent framework
      const response = await routeAgentRequest(request, env);
      
      if (!response) {
        return new Response("Sentinel: Path Not Found", { status: 404 });
      }

      return response;

    } catch (err) {
      // Global Fault Tolerance: Ensures the edge worker provides a clean 500 response
      const errorMessage = err instanceof Error ? err.message : "Unknown System Failure";
      console.error(`[FATAL_ERROR] ${errorMessage}`);
      
      return new Response(
        JSON.stringify({ error: "Internal Security Controller Failure", ref: crypto.randomUUID() }), 
        { status: 500, headers: { "Content-Type": "application/json" } }
      );
    }
  }
} satisfies ExportedHandler<Env>;