# Cloudflare Sentinel: Stateful Infrastructure Controller

![Cloudflare Agents](https://img.shields.io/badge/Cloudflare-Agents_SDK-orange)
![Durable Objects](https://img.shields.io/badge/Persistence-SQLite--Backed-blue)
<a href="https://deploy.workers.cloudflare.com/?url=https://github.com/anansri799/cf_ai_sentinel"><img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare"/></a>

Cloudflare Sentinel is a stateful security orchestrator built on the [Cloudflare Agents SDK](https://developers.cloudflare.com/agents/). This project moves beyond the "stateless chatbot" pattern, functioning as a distributed state machine that utilizes **SQLite-backed Durable Objects** to ensure strong consistency and global persistence of security metadata.

## Systems Design

The Sentinel Agent acts as a governed layer between user intent and Cloudflare infrastructure. By leveraging the latest Agents SDK (v0.5.0), the system implements a "Single Source of Truth" for security posture.

### Core Components
- **Orchestrator:** `meta/llama-3.3-70b-instruct` (via Workers AI)
- **State Store:** Durable Object with v1 SQLite Migrations
- **Governance:** Zod-enforced Tool Schemas & HITL Approval
- **Runtime:** Cloudflare Workers (Global Edge Network)



## Engineering

### 1. Deterministic State Encapsulation
To prevent the LLM from unilaterally modifying critical security postures, the agent utilizes a **Private State Controller** (`secureStateUpdate`). This method enforces system invariants—such as auto-escalating threat levels when audit thresholds are crossed—before committing changes to the Durable Object.

### 2. Contextual Telemetry Injection
At the start of every session, the agent injects a "System Snapshot" into the model's context window. This includes:
- **Instance ID:** Unique Durable Object identifier for trace tagging.
- **Threat Level:** Current global security posture retrieved from state.
- **Audit History:** A persistent count of all infrastructure interactions.

### 3. Human-in-the-Loop (HITL) Safety
Sensitive operations, specifically `deleteCloudData` (R2 purging), utilize the `needsApproval` pattern. This creates a persistent "Pending" state, requiring explicit administrative confirmation before the logic is executed, following the **Principle of Least Privilege (PoLP)**.

### 4. Distributed Resilience & Fault Tolerance
- **Retry Logic:** Implements exponential backoff via `this.retry()` to handle transient network failures in edge-to-storage communication.
- **Global Middleware:** A custom `fetch` handler wraps the agent routing in a global `try/catch` block to prevent stack trace leakage and ensure uptime reporting.

## Project Structure

```text
src/
  server.ts    # Core Agent logic, state controller, and tool definitions
  app.tsx      # React-based Security Dashboard (Kumo UI)
  client.tsx   # Client entry point
  styles.css   # Tailwind + Kumo CSS