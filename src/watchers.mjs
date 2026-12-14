/**
 * Local model server health & auto-discovery watcher.
 * Probes LM Studio / Ollama / OpenAI-compatible endpoints and syncs
 * online/offline status + unlimited free quota into AgentRelay.
 */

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
  const displayName = name || (provider === 'ollama' ? 'Local Ollama' : 'Local LM Studio');

  try {
    const res = await fetchImpl(endpoint, {
      method: 'GET',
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
    candidates.push({
      url: envUrl,
      provider: 'lm-studio',
      agentId: 'local-lm-studio-lan',
      name: 'Local AI (LM Studio LAN)',
    });
  }

  for (const raw of customUrls || []) {
    const clean = String(raw || '').trim();
    if (!clean) continue;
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
      try {
        const res = await fetchImpl(endpoint, {
          method: 'GET',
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
