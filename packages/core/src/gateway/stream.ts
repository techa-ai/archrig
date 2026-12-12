// SSE streaming support for gateway (ArchRig v0.3).

import { IncomingMessage } from 'http';
import { MergedConfig } from '../types.js';
import type { scanText, evaluateToolCall } from '../runtime/engine.js';
import type { deepScan } from '../runtime/model-detector.js';
import { createHash } from 'crypto';

export interface StreamDeps {
  scanText: typeof scanText;
  evaluateToolCall: typeof evaluateToolCall;
  deepScan: typeof deepScan;
}

interface StreamStats {
  textRedactions: number;
  toolCallsDropped: number;
  toolCallsHeld: number;
  secretsBlocked: number;
}

/** Buffer for holding back text to scan across chunks. */
const HOLDBACK_SIZE = 64;

/**
 * Process a streaming response from upstream. Redacts text in a hold-back buffer,
 * accumulates tool calls and evaluates them fully before emitting, blocks on secrets in output.
 */
export async function processStreamingResponse(
  upstreamResp: IncomingMessage,
  isOpenAI: boolean,
  config: MergedConfig,
  agent: string,
  root: string,
  deps: StreamDeps,
  emit: (chunk: string) => void,
  findApproved?: (root: string, agent: string, tool: string, argsHash: string, config?: any) => any,
  requestApproval?: (root: string, req: any, minApprovers?: number, deps?: any, config?: any) => any
): Promise<StreamStats> {
  const stats: StreamStats = {
    textRedactions: 0,
    toolCallsDropped: 0,
    toolCallsHeld: 0,
    secretsBlocked: 0
  };

  let holdbackBuffer = '';
  let buffer = '';

  // Track tool calls in progress
  const toolCalls: Map<number, { id?: string; name: string; args: string }> = new Map();
  let blocked = false;

  // For Anthropic: track content block index remapping
  let anthropicIndexMap: Map<number, number> = new Map();
  let anthropicNextIndex = 0;

  for await (const chunk of upstreamResp) {
    if (blocked) continue;

    const lines = (buffer + chunk.toString()).split('\n');
    buffer = lines.pop() || '';

    for (const line of lines) {
      if (!line.trim() || line.startsWith(':')) continue;

      if (line === 'data: [DONE]') {
        // Flush remaining text
        if (holdbackBuffer) {
          const verdict = deps.scanText(config, holdbackBuffer, { direction: 'output' });
          if (verdict.action === 'block') {
            const errorEvent = formatErrorEvent(isOpenAI, 'Secret detected in output');
            emit(errorEvent);
            stats.secretsBlocked++;
            blocked = true;
            break;
          }
          if (verdict.findings.length > 0) {
            stats.textRedactions++;
          }
          emit(formatTextDelta(isOpenAI, verdict.text));
          holdbackBuffer = '';
        }
        emit(line + '\n\n');
        continue;
      }

      if (line.startsWith('data: ')) {
        const dataStr = line.slice(6);
        let data: any;
        try {
          data = JSON.parse(dataStr);
        } catch {
          emit(line + '\n\n');
          continue;
        }

        if (isOpenAI) {
          const result = await processOpenAIChunk(data, config, agent, root, deps, toolCalls, holdbackBuffer, stats, findApproved, requestApproval);
          holdbackBuffer = result.holdbackBuffer;

          if (result.blocked) {
            const errorEvent = formatErrorEvent(isOpenAI, 'Secret detected in output');
            emit(errorEvent);
            blocked = true;
            break;
          }

          for (const outputLine of result.output) {
            emit(outputLine);
          }
        } else {
          const result = await processAnthropicEvent(data, config, agent, root, deps, toolCalls, holdbackBuffer, stats, anthropicIndexMap, anthropicNextIndex, findApproved, requestApproval);
          holdbackBuffer = result.holdbackBuffer;
          anthropicNextIndex = result.nextIndex;

          if (result.blocked) {
            const errorEvent = formatErrorEvent(isOpenAI, 'Secret detected in output');
            emit(errorEvent);
            blocked = true;
            break;
          }

          for (const outputLine of result.output) {
            emit(outputLine);
          }
        }
      } else {
        emit(line + '\n\n');
      }
    }
  }

  return stats;
}

async function processOpenAIChunk(
  data: any,
  config: MergedConfig,
  agent: string,
  root: string,
  deps: StreamDeps,
  toolCalls: Map<number, { id?: string; name: string; args: string }>,
  holdbackBuffer: string,
  stats: StreamStats,
  findApproved?: (root: string, agent: string, tool: string, argsHash: string, config?: any) => any,
  requestApproval?: (root: string, req: any, minApprovers?: number, deps?: any, config?: any) => any
): Promise<{ output: string[]; holdbackBuffer: string; blocked: boolean }> {
  const output: string[] = [];

  // No choices, or the final usage chunk (choices: []): pass it through unchanged.
  if (!data.choices || data.choices.length === 0) {
    output.push(`data: ${JSON.stringify(data)}\n\n`);
    return { output, holdbackBuffer, blocked: false };
  }

  for (const choice of data.choices) {
    const delta = choice.delta;

    // Handle text content
    if (delta.content) {
      const combined = holdbackBuffer + delta.content;

      if (combined.length > HOLDBACK_SIZE) {
        const toRelease = combined.slice(0, combined.length - HOLDBACK_SIZE);
        const toHold = combined.slice(combined.length - HOLDBACK_SIZE);

        const verdict = deps.scanText(config, toRelease, { direction: 'output' });

        if (verdict.action === 'block') {
          return { output: [], holdbackBuffer: '', blocked: true };
        }

        if (verdict.findings.length > 0) {
          stats.textRedactions++;
        }

        if (verdict.text) {
          const modifiedData = JSON.parse(JSON.stringify(data));
          modifiedData.choices[0].delta.content = verdict.text;
          output.push(`data: ${JSON.stringify(modifiedData)}\n\n`);
        }

        holdbackBuffer = toHold;
      } else {
        holdbackBuffer = combined;
      }
    }

    // Handle tool calls
    if (delta.tool_calls) {
      for (const toolCallDelta of delta.tool_calls) {
        const index = toolCallDelta.index;

        if (!toolCalls.has(index)) {
          toolCalls.set(index, { id: toolCallDelta.id, name: toolCallDelta.function?.name || '', args: '' });
        }

        const call = toolCalls.get(index)!;

        if (toolCallDelta.id) {
          call.id = toolCallDelta.id;
        }
        if (toolCallDelta.function?.name) {
          call.name = toolCallDelta.function.name;
        }
        if (toolCallDelta.function?.arguments) {
          call.args += toolCallDelta.function.arguments;
        }

        // Check if tool call is complete
        if (call.name && call.args) {
          try {
            const args = JSON.parse(call.args);
            const argsHash = createHash('sha256').update(JSON.stringify(args)).digest('hex');
            const verdict = deps.evaluateToolCall(config, { agent, tool: call.name, args });

            if (verdict.action === 'block') {
              stats.toolCallsDropped++;
              toolCalls.delete(index);
            } else if (verdict.action === 'approve') {
              const existing = await findApproved?.(root, agent, call.name, argsHash, config);
              if (existing) {
                // Emit approved call
                const completeCall = {
                  id: call.id,
                  type: 'function',
                  function: { name: call.name, arguments: call.args }
                };
                const emitData = {
                  ...data,
                  choices: [{
                    ...choice,
                    delta: { tool_calls: [{ index, ...completeCall }] }
                  }]
                };
                output.push(`data: ${JSON.stringify(emitData)}\n\n`);
                toolCalls.delete(index);
              } else {
                // Request approval
                requestApproval?.(root, {
                  agent,
                  tool: call.name,
                  argsHash,
                  action: verdict.approvalAction,
                  summary: `${call.name}(${Object.keys(args).slice(0, 2).join(', ')}...)`
                }, undefined, undefined, config);
                stats.toolCallsHeld++;
                toolCalls.delete(index);
              }
            } else {
              // Emit allowed call
              const completeCall = {
                id: call.id,
                type: 'function',
                function: { name: call.name, arguments: call.args }
              };
              const emitData = {
                ...data,
                choices: [{
                  ...choice,
                  delta: { tool_calls: [{ index, ...completeCall }] }
                }]
              };
              output.push(`data: ${JSON.stringify(emitData)}\n\n`);
              toolCalls.delete(index);
            }
          } catch {
            // Not complete yet, keep accumulating
          }
        }
      }
    } else if (!delta.content && Object.keys(delta).length > 0) {
      // Other delta fields (role, etc)
      output.push(`data: ${JSON.stringify(data)}\n\n`);
    }

    // Handle finish_reason changes
    if (choice.finish_reason) {
      output.push(`data: ${JSON.stringify(data)}\n\n`);
    }
  }

  return { output, holdbackBuffer, blocked: false };
}

async function processAnthropicEvent(
  data: any,
  config: MergedConfig,
  agent: string,
  root: string,
  deps: StreamDeps,
  toolCalls: Map<number, { id?: string; name: string; args: string }>,
  holdbackBuffer: string,
  stats: StreamStats,
  indexMap: Map<number, number>,
  nextIndex: number,
  findApproved?: (root: string, agent: string, tool: string, argsHash: string, config?: any) => any,
  requestApproval?: (root: string, req: any, minApprovers?: number, deps?: any, config?: any) => any
): Promise<{ output: string[]; holdbackBuffer: string; blocked: boolean; nextIndex: number }> {
  const output: string[] = [];
  const eventType = data.type;
  const originalIndex = data.index;

  // Pass through message-level events
  if (eventType === 'message_start' || eventType === 'message_delta' || eventType === 'message_stop') {
    output.push(`event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`);
    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // Handle content_block_start
  if (eventType === 'content_block_start') {
    if (data.content_block?.type === 'tool_use') {
      const toolName = data.content_block.name;
      toolCalls.set(originalIndex, { id: data.content_block.id, name: toolName, args: '' });
      // Don't emit yet, don't assign index yet
      return { output, holdbackBuffer, blocked: false, nextIndex };
    }

    // Text block - assign remapped index
    if (!indexMap.has(originalIndex)) {
      indexMap.set(originalIndex, nextIndex++);
    }
    const remappedIndex = indexMap.get(originalIndex)!;
    const remappedData = { ...data, index: remappedIndex };
    output.push(`event: ${eventType}\ndata: ${JSON.stringify(remappedData)}\n\n`);
    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // Handle content_block_stop for text blocks. Tool blocks fall through to the tool check below.
  if (eventType === 'content_block_stop' && !toolCalls.has(originalIndex)) {
    // Flush holdback buffer for text blocks
    if (holdbackBuffer && !toolCalls.has(originalIndex)) {
      const verdict = deps.scanText(config, holdbackBuffer, { direction: 'output' });
      if (verdict.action === 'block') {
        return { output: [], holdbackBuffer: '', blocked: true, nextIndex };
      }
      if (verdict.findings.length > 0) {
        stats.textRedactions++;
      }
      if (verdict.text) {
        const remappedIndex = indexMap.get(originalIndex) ?? originalIndex;
        const modifiedData = {
          type: 'content_block_delta',
          index: remappedIndex,
          delta: { type: 'text_delta', text: verdict.text }
        };
        output.push(`event: content_block_delta\ndata: ${JSON.stringify(modifiedData)}\n\n`);
      }
      holdbackBuffer = '';
    }

    // Emit stop for non-tool blocks
    if (!toolCalls.has(originalIndex)) {
      const remappedIndex = indexMap.get(originalIndex) ?? originalIndex;
      const remappedData = { ...data, index: remappedIndex };
      output.push(`event: ${eventType}\ndata: ${JSON.stringify(remappedData)}\n\n`);
    }
    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // Handle text deltas
  if (eventType === 'content_block_delta' && data.delta?.type === 'text_delta') {
    const textDelta = data.delta.text;
    const combined = holdbackBuffer + textDelta;

    if (combined.length > HOLDBACK_SIZE) {
      const toRelease = combined.slice(0, combined.length - HOLDBACK_SIZE);
      const toHold = combined.slice(combined.length - HOLDBACK_SIZE);

      const verdict = deps.scanText(config, toRelease, { direction: 'output' });

      if (verdict.action === 'block') {
        return { output: [], holdbackBuffer: '', blocked: true, nextIndex };
      }

      if (verdict.findings.length > 0) {
        stats.textRedactions++;
      }

      if (verdict.text) {
        const remappedIndex = indexMap.get(originalIndex) ?? originalIndex;
        const modifiedData = {
          ...data,
          index: remappedIndex,
          delta: { type: 'text_delta', text: verdict.text }
        };
        output.push(`event: content_block_delta\ndata: ${JSON.stringify(modifiedData)}\n\n`);
      }

      holdbackBuffer = toHold;
    } else {
      holdbackBuffer = combined;
    }

    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // Handle tool input deltas
  if (eventType === 'content_block_delta' && data.delta?.type === 'input_json_delta') {
    const jsonDelta = data.delta.partial_json;

    if (toolCalls.has(originalIndex)) {
      const call = toolCalls.get(originalIndex)!;
      call.args += jsonDelta;
    }

    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // When a tool_use block stops, evaluate it
  if (eventType === 'content_block_stop' && toolCalls.has(originalIndex)) {
    const call = toolCalls.get(originalIndex)!;

    try {
      const args = JSON.parse(call.args);
      const argsHash = createHash('sha256').update(JSON.stringify(args)).digest('hex');
      const verdict = deps.evaluateToolCall(config, { agent, tool: call.name, args });

      if (verdict.action === 'block') {
        stats.toolCallsDropped++;
        // Convert to text block with new index
        if (!indexMap.has(originalIndex)) {
          indexMap.set(originalIndex, nextIndex++);
        }
        const remappedIndex = indexMap.get(originalIndex)!;

        output.push(`event: content_block_start\ndata: ${JSON.stringify({
          type: 'content_block_start',
          index: remappedIndex,
          content_block: { type: 'text', text: '' }
        })}\n\n`);

        output.push(`event: content_block_delta\ndata: ${JSON.stringify({
          type: 'content_block_delta',
          index: remappedIndex,
          delta: { type: 'text_delta', text: `[Tool ${call.name} was blocked by ArchRig]` }
        })}\n\n`);

        output.push(`event: content_block_stop\ndata: ${JSON.stringify({
          type: 'content_block_stop',
          index: remappedIndex
        })}\n\n`);
      } else if (verdict.action === 'approve') {
        const existing = await findApproved?.(root, agent, call.name, argsHash, config);
        if (existing) {
          // Emit approved tool use block with new index
          if (!indexMap.has(originalIndex)) {
            indexMap.set(originalIndex, nextIndex++);
          }
          const remappedIndex = indexMap.get(originalIndex)!;

          output.push(`event: content_block_start\ndata: ${JSON.stringify({
            type: 'content_block_start',
            index: remappedIndex,
            content_block: { type: 'tool_use', id: call.id, name: call.name, input: {} }
          })}\n\n`);

          // Arguments as one delta, the shape SDK stream accumulators expect.
          output.push(`event: content_block_delta\ndata: ${JSON.stringify({
            type: 'content_block_delta',
            index: remappedIndex,
            delta: { type: 'input_json_delta', partial_json: JSON.stringify(args) }
          })}\n\n`);

          output.push(`event: content_block_stop\ndata: ${JSON.stringify({
            type: 'content_block_stop',
            index: remappedIndex
          })}\n\n`);
        } else {
          // Request approval and convert to text block
          const approval = requestApproval?.(root, {
            agent,
            tool: call.name,
            argsHash,
            action: verdict.approvalAction,
            summary: `${call.name}(${Object.keys(args).slice(0, 2).join(', ')}...)`
          }, undefined, undefined, config);
          stats.toolCallsHeld++;

          if (!indexMap.has(originalIndex)) {
            indexMap.set(originalIndex, nextIndex++);
          }
          const remappedIndex = indexMap.get(originalIndex)!;
          const approvalId = approval?.id || 'unknown';

          output.push(`event: content_block_start\ndata: ${JSON.stringify({
            type: 'content_block_start',
            index: remappedIndex,
            content_block: { type: 'text', text: '' }
          })}\n\n`);

          output.push(`event: content_block_delta\ndata: ${JSON.stringify({
            type: 'content_block_delta',
            index: remappedIndex,
            delta: { type: 'text_delta', text: `[Tool ${call.name} requires approval. Run: archrig approvals approve ${approvalId}]` }
          })}\n\n`);

          output.push(`event: content_block_stop\ndata: ${JSON.stringify({
            type: 'content_block_stop',
            index: remappedIndex
          })}\n\n`);
        }
      } else {
        // Emit allowed tool use block with new index
        if (!indexMap.has(originalIndex)) {
          indexMap.set(originalIndex, nextIndex++);
        }
        const remappedIndex = indexMap.get(originalIndex)!;

        output.push(`event: content_block_start\ndata: ${JSON.stringify({
          type: 'content_block_start',
          index: remappedIndex,
          content_block: { type: 'tool_use', id: call.id, name: call.name, input: {} }
        })}\n\n`);

        output.push(`event: content_block_delta\ndata: ${JSON.stringify({
          type: 'content_block_delta',
          index: remappedIndex,
          delta: { type: 'input_json_delta', partial_json: JSON.stringify(args) }
        })}\n\n`);

        output.push(`event: content_block_stop\ndata: ${JSON.stringify({
          type: 'content_block_stop',
          index: remappedIndex
        })}\n\n`);
      }
    } catch {
      stats.toolCallsDropped++;
    }

    toolCalls.delete(originalIndex);
    return { output, holdbackBuffer, blocked: false, nextIndex };
  }

  // Other events
  if (originalIndex !== undefined && indexMap.has(originalIndex)) {
    const remappedData = { ...data, index: indexMap.get(originalIndex) };
    output.push(`event: ${eventType}\ndata: ${JSON.stringify(remappedData)}\n\n`);
  } else {
    output.push(`event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`);
  }
  return { output, holdbackBuffer, blocked: false, nextIndex };
}

function formatTextDelta(isOpenAI: boolean, text: string): string {
  if (isOpenAI) {
    const data = {
      choices: [{ delta: { content: text }, index: 0 }]
    };
    return `data: ${JSON.stringify(data)}\n\n`;
  } else {
    const data = {
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'text_delta', text }
    };
    return `event: content_block_delta\ndata: ${JSON.stringify(data)}\n\n`;
  }
}

function formatErrorEvent(isOpenAI: boolean, message: string): string {
  if (isOpenAI) {
    const data = {
      error: { type: 'archrig_blocked', message }
    };
    return `data: ${JSON.stringify(data)}\n\ndata: [DONE]\n\n`;
  } else {
    const data = {
      type: 'error',
      error: { type: 'archrig_blocked', message }
    };
    return `event: error\ndata: ${JSON.stringify(data)}\n\n`;
  }
}

/**
 * Scan tool_result content with both pattern and model detection.
 * Returns block findings if either stage detects a threat.
 */
export async function scanToolResult(
  config: MergedConfig,
  content: string,
  root: string,
  deps: StreamDeps
): Promise<{ blocked: boolean; reasons: string[]; controls: string[] }> {
  // Pattern scan first
  const verdict = deps.scanText(config, content, { direction: 'input', source: 'untrusted' });

  if (verdict.action === 'block') {
    return {
      blocked: true,
      reasons: verdict.findings.map(f => f.rule),
      controls: verdict.findings.map(f => f.control)
    };
  }

  // Model based detection (AR-DEF-04)
  const deepFindings = await deps.deepScan(config, content, {
    direction: 'input',
    source: 'untrusted',
    origin: 'gateway:tool_result'
  }, root);

  if (deepFindings.length > 0) {
    return {
      blocked: true,
      reasons: deepFindings.map(f => f.rule),
      controls: deepFindings.map(f => f.control)
    };
  }

  return { blocked: false, reasons: [], controls: [] };
}
