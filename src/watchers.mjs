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
