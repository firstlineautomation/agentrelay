import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Safe 1-click auto-connect for local MCP clients + double-click launcher generator.
 * Always creates a timestamped backup before editing an existing config file.
 */

export function getTargetDefinitions(homeDir = os.homedir()) {
  return [
    {
      id: 'claude-code',
      name: 'Claude Code',
      configPath: path.join(homeDir, '.claude.json'),
      hint: '~/.claude.json',
    },
    {
      id: 'cursor',
      name: 'Cursor',
      configPath: path.join(homeDir, '.cursor', 'mcp.json'),
      hint: '~/.cursor/mcp.json',
    },
    {
      id: 'antigravity',
      name: 'Antigravity / Gemini',
      configPath: path.join(homeDir, '.gemini', 'config', 'mcp_config.json'),
      hint: '~/.gemini/config/mcp_config.json',
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      configPath: path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
      hint: '~/.codeium/windsurf/mcp_config.json',
    },
  ];
}

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return { exists: false, data: null, error: null };
  try {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (!raw) return { exists: true, data: {}, error: null };
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { exists: true, data: null, error: 'Config file is not a JSON object' };
    }
    return { exists: true, data: parsed, error: null };
  } catch (err) {
    return { exists: true, data: null, error: err.message || 'Invalid JSON' };
  }
}

export function inspectAutoConnectTargets({ homeDir = os.homedir() } = {}) {
  return getTargetDefinitions(homeDir).map((def) => {
    const parentExists = fs.existsSync(path.dirname(def.configPath));
    const { exists, data, error } = readJsonSafe(def.configPath);
    const alreadyConnected = Boolean(data?.mcpServers?.agentrelay);
    return {
      id: def.id,
      name: def.name,
      configPath: def.configPath,
      hint: def.hint,
      detected: exists || parentExists,
      fileExists: exists,
      alreadyConnected,
      parseError: error,
    };
  });
}

export function autoConnectTool({ toolId, cliPath, homeDir = os.homedir() } = {}) {
  if (!toolId) throw new Error('toolId is required');
  if (!cliPath) throw new Error('cliPath is required');

  const target = getTargetDefinitions(homeDir).find((t) => t.id === toolId);
  if (!target) {
    throw new Error(`Unknown toolId "${toolId}". Expected one of: claude-code, cursor, antigravity, windsurf`);
  }

  const { exists, data, error } = readJsonSafe(target.configPath);
  if (error) {
    throw new Error(`Cannot safely edit ${target.configPath}: ${error}`);
  }

  let backupPath = null;
  if (exists) {
    backupPath = `${target.configPath}.agentrelay.bak.${Date.now()}`;
    fs.copyFileSync(target.configPath, backupPath);
  } else {
    fs.mkdirSync(path.dirname(target.configPath), { recursive: true });
  }

  const nextConfig = data ? { ...data } : {};
  const existingServers =
    nextConfig.mcpServers && typeof nextConfig.mcpServers === 'object' && !Array.isArray(nextConfig.mcpServers)
      ? { ...nextConfig.mcpServers }
      : {};

  const normalizedCli = path.resolve(cliPath).replace(/\\/g, '/');
  existingServers.agentrelay = {
    command: 'node',
    args: [normalizedCli, 'mcp'],
  };
  nextConfig.mcpServers = existingServers;

  const tmpPath = `${target.configPath}.agentrelay.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(nextConfig, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, target.configPath);

  return {
    ok: true,
    toolId: target.id,
    name: target.name,
    configPath: target.configPath,
    backupPath,
    alreadyConnected: true,
  };
}

function posixSingleQuote(value, label = 'value') {
  const str = String(value ?? '');
  if (/[\0\r\n]/.test(str)) {
    throw new Error(`Invalid ${label}: control characters (NUL/CR/LF) are not allowed.`);
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
}

export function buildLauncherScript({ cliPath, port = 4310, platform = process.platform } = {}) {
  const parsedPort = Number(port);
  const safePort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 4310;
  const rawCli = String(cliPath || '');
  if (/[\0\r\n]/.test(rawCli)) {
    throw new Error('Invalid cliPath: control characters (NUL/CR/LF) are not allowed.');
  }
  // Resolve with the TARGET platform's path semantics so a POSIX launcher built on a
  // Windows host keeps its POSIX path (host path.resolve would yield "D:\tmp\...").
  const resolvedCli = platform === 'win32' ? path.resolve(rawCli) : path.posix.resolve(rawCli);
  if (/[\0\r\n]/.test(resolvedCli)) {
    throw new Error('Invalid cliPath: control characters (NUL/CR/LF) are not allowed.');
  }
  if (platform === 'win32') {
    const winCli = resolvedCli.replace(/\//g, '\\');
    if (/["%&|<>^!]/.test(winCli)) {
      throw new Error('Invalid cliPath for Windows batch launcher: unsafe shell metacharacters are not allowed.');
    }
    return {
      filename: 'AgentRelay.bat',
      platform: 'win32',
      content: [
        '@echo off',
        'title AgentRelay',
        'echo Starting AgentRelay on http://127.0.0.1:' + safePort + ' ...',
        `node "${winCli}" --port ${safePort}`,
        'pause',
        '',
      ].join('\r\n'),
    };
  }
  const unixCli = resolvedCli.replace(/\\/g, '/');
  const quotedCli = posixSingleQuote(unixCli, 'cliPath');
  const filename = platform === 'darwin' ? 'AgentRelay.command' : 'AgentRelay.sh';
  return {
    filename,
    platform,
    content: [
      '#!/usr/bin/env bash',
      `echo 'Starting AgentRelay on http://127.0.0.1:${safePort} ...'`,
      `node ${quotedCli} --port ${safePort}`,
      '',
    ].join('\n'),
  };
}

export function saveDesktopLauncher({
  cliPath,
  port = 4310,
  homeDir = os.homedir(),
  platform = process.platform,
} = {}) {
  const script = buildLauncherScript({ cliPath, port, platform });
  const desktopDir = path.join(homeDir, 'Desktop');
  const targetDir = fs.existsSync(desktopDir) ? desktopDir : homeDir;
  const targetPath = path.join(targetDir, script.filename);
  fs.writeFileSync(targetPath, script.content, 'utf8');
  if (platform !== 'win32') {
    try {
      fs.chmodSync(targetPath, 0o755);
    } catch {
      // ignore chmod failures on non-POSIX filesystems
    }
  }
  return {
    ok: true,
    filename: script.filename,
    path: targetPath,
  };
}
