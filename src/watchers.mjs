/**
 * Local model server health & auto-discovery watcher.
 * Probes LM Studio / Ollama / OpenAI-compatible endpoints and syncs
 * online/offline status + unlimited free quota into AgentRelay.
 */

import net from 'node:net';
import { DEFAULT_COLD_START_POLICY, normalizeColdStartPolicy, wakeLocalModel, withColdStartRetry } from './providers.mjs';

function normalizeBaseUrl(rawUrl) {
  const clean = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!clean) return '';
  return clean.replace(/\/(v1\/models|api\/tags|v1\/completions|v1\/chat\/completions|api\/generate)$/i, '');
}

const MDNS_LOCAL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.local$/;

export function isAllowedLocalUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const rawHost = parsed.hostname.toLowerCase();
    const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
    if (!host) return false;

    const ipVersion = net.isIP(host);
    if (ipVersion === 4) {
      const parts = host.split('.').map(Number);
      if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
      // Loopback 127.0.0.0/8
      if (parts[0] === 127) return true;
      // RFC1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
      // (Explicitly excludes 169.254.0.0/16 link-local / cloud metadata, 0.0.0.0/8, etc.)
      if (parts[0] === 10) return true;
      if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
      if (parts[0] === 192 && parts[1] === 168) return true;
      return false;
    }
    if (ipVersion === 6) {
      // Only exact IPv6 loopback (rejects IPv4-mapped ::ffff:..., link-local fe80::..., etc.)
      return host === '::1';
    }
    // Hostname (not an IP literal): allow only exact "localhost" or valid "*.local" mDNS names
    if (host === 'localhost') return true;
    if (MDNS_LOCAL_RE.test(host)) return true;
    return false;
  } catch {
    return false;
  }
}

function normalizeModelsEndpoint(baseUrl, provider) {
  const clean = String(baseUrl || '').trim().replace(/\/+$/, '');
  if (!clean) throw new Error('url is required to probe a local provider');
  if (clean.endsWith('/v1/models') || clean.endsWith('/api/tags')) return clean;
  if (provider === 'ollama') return `${clean}/api/tags`;
  return `${clean}/v1/models`;
}

function extractModelIds(payload) {
  if (!payload || typeof payload !== 'object') return [];
  if (Array.isArray(payload.data)) {
    return payload.data.map((m) => m.id || m.name).filter(Boolean);
  }
  if (Array.isArray(payload.models)) {
    return payload.models.map((m) => m.name || m.model || m.id).filter(Boolean);
  }
  return [];
}

export async function probeLocalProvider({
  hub,
  url,
  agentId = 'local-llm',
  name,
  provider = 'lm-studio',
  role = 'docs',
  capabilities = ['docs', 'summaries', 'boilerplate', 'tests'],
  workspace = 'default',
  timeoutMs = 3000,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!hub) throw new Error('hub instance is required');
  const endpoint = normalizeModelsEndpoint(url, provider);
  if (!isAllowedLocalUrl(endpoint)) {
    throw new Error(`Local AI URL "${url}" must be a localhost or private LAN address.`);
  }
  const displayName = name || (provider === 'ollama' ? 'Local Ollama' : 'Local LM Studio');

  try {
    const res = await fetchImpl(endpoint, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(Math.max(500, Number(timeoutMs) || 3000)),
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = await res.json().catch(() => ({}));
    const models = extractModelIds(data);
    const modelSummary = models.length
      ? `Online (${models.slice(0, 3).join(', ')}${models.length > 3 ? ` +${models.length - 3}` : ''})`
      : 'Online and ready';

    const checkInResult = hub.checkIn({
      agentId,
      name: displayName,
      provider,
      role,
      status: 'idle',
      currentTask: modelSummary,
      workspace,
      quotaUnit: 'unlimited',
      costTier: 'free',
      capabilities,
      endpointUrl: normalizeBaseUrl(url),
      modelId: models[0] || '',
    });

    return {
      online: true,
      endpoint,
      models,
      agent: checkInResult.agent,
    };
  } catch (err) {
    // If agent was already registered, mark it offline and release claims
    let checkedOut = false;
    try {
      hub.checkOut({
        agentId,
        releaseClaims: true,
        note: `Local endpoint unreachable (${err.message || 'timeout'})`,
      });
      checkedOut = true;
    } catch {
      // Agent wasn't registered yet; leave board clean
    }

    return {
      online: false,
      endpoint,
      models: [],
      checkedOut,
      error: err.message || 'Unreachable',
    };
  }
}

/**
 * Scan common local AI ports (LM Studio 1234/1235, Ollama 11434, plus optional custom/env hosts)
 * and automatically register any reachable local model server as a free/unlimited assistant.
 */
export async function scanLocalProviders({
  hub,
  workspace = 'default',
  customUrls = [],
  timeoutMs = 900,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!hub) throw new Error('hub instance is required');

  const candidates = [
    { url: 'http://127.0.0.1:1234', provider: 'lm-studio', agentId: 'local-lm-studio', name: 'Local AI (LM Studio)' },
    { url: 'http://127.0.0.1:1235', provider: 'lm-studio', agentId: 'local-lm-studio-1235', name: 'Local AI (LM Studio)' },
    { url: 'http://127.0.0.1:11434', provider: 'ollama', agentId: 'local-ollama', name: 'Local AI (Ollama)' },
  ];

  if (process.env.LMSTUDIO_HOST) {
    const host = String(process.env.LMSTUDIO_HOST).trim();
    const port = String(process.env.LMSTUDIO_PORT || '1234').trim();
    const envUrl = host.startsWith('http') ? host : `http://${host}:${port}`;
    if (isAllowedLocalUrl(envUrl)) {
      candidates.push({
        url: envUrl,
        provider: 'lm-studio',
        agentId: 'local-lm-studio-lan',
        name: 'Local AI (LM Studio LAN)',
      });
    }
  }

  for (const raw of customUrls || []) {
    const clean = String(raw || '').trim();
    if (!clean) continue;
    if (!isAllowedLocalUrl(clean)) {
      throw new Error(`Local AI URL "${clean}" must be a localhost or private LAN address.`);
    }
    const isOllama = clean.includes(':11434') || clean.includes('/api/tags');
    candidates.push({
      url: clean,
      provider: isOllama ? 'ollama' : 'lm-studio',
      agentId: isOllama ? 'local-ollama-custom' : 'local-ai-custom',
      name: isOllama ? 'Local AI (Ollama)' : 'Local AI (LM Studio)',
    });
  }

  // Deduplicate by normalized URL
  const seen = new Set();
  const uniqueCandidates = candidates.filter((c) => {
    const key = c.url.replace(/\/+$/, '').toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const settled = await Promise.all(
    uniqueCandidates.map(async (c) => {
      const endpoint = normalizeModelsEndpoint(c.url, c.provider);
      if (!isAllowedLocalUrl(endpoint)) {
        return { ...c, endpoint, online: false, models: [], error: 'URL must be a localhost or private LAN address' };
      }
      try {
        const res = await fetchImpl(endpoint, {
          method: 'GET',
          redirect: 'error',
          signal: AbortSignal.timeout(Math.max(400, Number(timeoutMs) || 900)),
        });
        if (!res.ok) return { ...c, endpoint, online: false, models: [], error: `HTTP ${res.status}` };
        const data = await res.json().catch(() => ({}));
        const models = extractModelIds(data);
        const topModel = models[0] ? ` (${models[0]})` : '';
        const checkInResult = hub.checkIn({
          agentId: c.agentId,
          name: c.name,
          provider: c.provider,
          role: 'docs',
          status: 'active',
          currentTask: `Ready for simple tasks, drafts & summaries${topModel}`,
          workspace,
          quotaUnit: 'unlimited',
          costTier: 'free',
          capabilities: ['docs', 'summaries', 'boilerplate', 'tests', 'cleanup'],
          endpointUrl: normalizeBaseUrl(c.url),
          modelId: models[0] || '',
        });
        return {
          ...c,
          endpoint,
          online: true,
          models,
          agent: checkInResult.agent,
        };
      } catch (err) {
        return { ...c, endpoint, online: false, models: [], error: err.message || 'Unreachable' };
      }
    })
  );

  const found = settled.filter((r) => r.online);
  return {
    scannedCount: uniqueCandidates.length,
    foundCount: found.length,
    found,
    results: settled,
  };
}

/**
 * Execute a queued/assigned task directly against a connected local AI server
 * (LM Studio / Ollama OpenAI-compatible endpoint), save the output as Finished Work,
 * mark the task done, and optionally submit it for another AI to double-check.
 */
export async function runTaskOnLocalAi({
  hub,
  taskId,
  agentId,
  submitForReview = true,
  timeoutMs = 55000,
  fetchImpl = globalThis.fetch,
  coldStartPolicy,
} = {}) {
  if (!hub) throw new Error('hub instance is required');
  if (!taskId) throw new Error('taskId is required');
  // v0.6.0 — LM Studio cold-start: at most ONE wake-up + ONE retry per run
  const csPolicy = normalizeColdStartPolicy(
    {},
    coldStartPolicy || (typeof hub.getColdStartPolicy === 'function' ? hub.getColdStartPolicy() : DEFAULT_COLD_START_POLICY)
  );
  let coldStart = null;

  const board = hub.getBoard({ includeOffline: true });
  const task = (board.tasks || []).find((t) => t.id === taskId);
  if (!task) throw new Error(`Task "${taskId}" not found`);

  const targetAgent =
    (agentId && (board.agents || []).find((a) => a.id === agentId)) ||
    (task.assignedAgentId && (board.agents || []).find((a) => a.id === task.assignedAgentId && a.endpointUrl)) ||
    (board.agents || []).find((a) => a.status !== 'offline' && a.endpointUrl);

  if (!targetAgent) {
    throw new Error('No connected local AI server with an endpoint URL was found. Scan or connect LM Studio / Ollama first.');
  }
  const baseUrl = normalizeBaseUrl(targetAgent.endpointUrl);
  if (!baseUrl || !isAllowedLocalUrl(baseUrl)) {
    throw new Error(`Local AI URL "${targetAgent.endpointUrl}" must be a localhost or private LAN address.`);
  }

  hub.updateTask({
    taskId,
    status: 'in_progress',
    assignedAgentId: targetAgent.id,
    assignmentReason: `Running directly on ${targetAgent.name}`,
  });

  const promptLines = [
    'You are a helpful, concise assistant completing a task from a shared team board.',
    `Task: ${task.title}`,
  ];
  if (task.description) promptLines.push(`Details: ${task.description}`);
  if (task.scopes?.length) promptLines.push(`Focus items: ${task.scopes.join(', ')}`);
  promptLines.push('');
  promptLines.push('Provide a clear, directly usable response with no preamble:');
  const prompt = promptLines.join('\n');

  const isOllama = String(targetAgent.provider || '').toLowerCase().includes('ollama');
  const model = targetAgent.modelId || undefined;
  const signal = AbortSignal.timeout(Math.max(3000, Number(timeoutMs) || 55000));

  let outputText = '';
  try {
    if (isOllama) {
      const res = await fetchImpl(`${baseUrl}/api/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: model || 'llama3.2', prompt, stream: false }),
        redirect: 'error',
        signal,
      });
      if (!res.ok) throw new Error(`Local Ollama returned HTTP ${res.status}`);
      const data = await res.json();
      outputText = String(data.response || '').trim();
    } else {
      // Prefer /v1/completions (fast on local models without hidden thinking loops), fall back to /v1/chat/completions.
      // An HTTP 400 "model not loaded" triggers exactly one JIT wake-up request and one retry first.
      const completionsBody = JSON.stringify({
        ...(model ? { model } : {}),
        prompt,
        max_tokens: 800,
        temperature: 0.3,
      });
      const primary = await withColdStartRetry({
        policy: csPolicy,
        attempt: () =>
          fetchImpl(`${baseUrl}/v1/completions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: completionsBody,
            redirect: 'error',
            signal,
          }),
        wake: () => wakeLocalModel({ baseUrl, model, policy: csPolicy, fetchImpl }),
      });
      coldStart = primary.coldStart;
      let data;
      if (primary.ok) {
        data = primary.data;
      } else {
        const res = await fetchImpl(`${baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...(model ? { model } : {}),
            messages: [{ role: 'user', content: prompt }],
            max_tokens: 800,
            temperature: 0.3,
          }),
          redirect: 'error',
          signal,
        });
        if (!res.ok) {
          const wakeNote =
            coldStart?.coldStartDetected && !coldStart.wakeOk ? ` (model wake-up failed: ${coldStart.wakeError})` : '';
          throw new Error(`Local AI server returned HTTP ${res.status}${wakeNote}`);
        }
        data = await res.json();
      }
      const first = data?.choices?.[0];
      outputText = String(first?.text ?? first?.message?.content ?? '').trim();
    }

    // Strip any accidental <think>...</think> blocks from reasoning models
    outputText = outputText.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
    if (!outputText) {
      throw new Error('Local AI returned an empty response.');
    }

    const completed = hub.completeTaskWithResult({
      taskId,
      agentId: targetAgent.id,
      resultSummary: outputText,
      submitForReview: Boolean(submitForReview),
    });

    return {
      ok: true,
      agent: targetAgent,
      output: outputText,
      task: completed.task,
      workItem: completed.workItem,
      unlockedTasks: completed.unlockedTasks,
      coldStart,
    };
  } catch (err) {
    // Restore task cleanly to assigned so user can retry or move it
    try {
      hub.updateTask({
        taskId,
        status: 'assigned',
        assignedAgentId: targetAgent.id,
        assignmentReason: `Local run failed: ${err.message || 'error'}`,
      });
    } catch {
      // ignore
    }
    throw err;
  }
}
