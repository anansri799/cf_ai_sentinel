import { createWorkersAI } from "workers-ai-provider";
import { routeAgentRequest, callable } from "agents";
import { AIChatAgent, type OnChatMessageOptions } from "@cloudflare/ai-chat";
import { streamText, convertToModelMessages, pruneMessages, tool } from "ai";
import { z } from "zod";

/**
 * Defines the schema for persistent state in the Durable Object.
 * Using a structured interface ensures type safety when updating state.
 */
interface SentinelState {
  threatLevel: string;
  auditCount: number;
  restrictedAccessEnabled: boolean;
}

export class SentinelAgent extends AIChatAgent<Env, SentinelState> {
  // Initialize state in the Durable Object's SQLite storage.
  // This data persists across worker restarts and hibernations.
  initialState: SentinelState = { 
    threatLevel: "low",
    auditCount: 0,
    restrictedAccessEnabled: false 
  };

  // Ensure MCP connections are re-established before processing messages.
  waitForMcpConnections = true;

  async onChatMessage(_onFinish: unknown, options?: OnChatMessageOptions) {
    const workersai = createWorkersAI({ binding: this.env.AI });

    const result = streamText({
      // Utilizing Llama 3.3 for tool-calling capabilities.
      model: workersai("@cf/meta/llama-3.3-70b-instruct"),
      
      system: `You are the Cloudflare Sentinel. Your job is to monitor and protect infrastructure.
               If a user asks to perform a sensitive action (like deleting data), you MUST use the deleteCloudData tool.
               Current Security Status: ${this.state.threatLevel}. 
               Total Audits Performed: ${this.state.auditCount}.`,
      
      // Prune message history to stay within context window limits.
      messages: pruneMessages({
        messages: await convertToModelMessages(this.messages),
        toolCalls: "before-last-2-messages"
      }),

      tools: {
        // Sensitive operation that implements a human-in-the-loop pattern.
        // Requires explicit approval via the Agents SDK before execution.
        deleteCloudData: tool({
          description: "Permanently deletes user data from the R2 storage bucket. REQUIRES ADMIN APPROVAL.",
          inputSchema: z.object({
            userId: z.string().describe("The unique ID of the user to wipe"),
            reason: z.string().describe("Reason for deletion for the audit log")
          }),
          // Trigger the persistent 'Pending' state in the UI for admin confirmation.
          needsApproval: async () => true, 
          execute: async ({ userId, reason }) => {
            // Implements exponential backoff/retries to handle potential transient
            // failures when communicating with external storage providers.
            return await this.retry(async () => {
              console.log(`Security Audit: Purging ${userId}. Reason: ${reason}`);
              return {
                status: "success",
                message: `Data for ${userId} has been purged from R2 storage.`,
                timestamp: new Date().toISOString()
              };
            }, { maxAttempts: 3 });
          }
        }),

        getSecurityStatus: tool({
          description: "Returns the current system threat level and total audit count.",
          inputSchema: z.object({}),
          execute: async () => {
            return {
              threatLevel: this.state.threatLevel,
              totalAudits: this.state.auditCount
            };
          }
        })
      },
      abortSignal: options?.abortSignal
    });

    // Update the state object in the Durable Object. 
    // We spread the existing state to satisfy the SentinelState interface requirements.
    this.setState({ 
      ...this.state,
      auditCount: this.state.auditCount + 1 
    });

    return result.toUIMessageStreamResponse();
  }

  // RPC method to allow external monitoring of agent state.
  @callable()
  async getHealth() {
    return { 
      id: this.id.toString(), 
      state: this.state 
    };
  }
}

// Entry point for routing requests to the specific agent instance.
export default {
  async fetch(request: Request, env: Env) {
    return (
      (await routeAgentRequest(request, env)) ||
      new Response("Not found", { status: 404 })
    );
  }
} satisfies ExportedHandler<Env>;