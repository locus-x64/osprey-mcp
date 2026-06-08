import crypto from 'crypto';
import { config } from './config.js';

const TOOL_DEFINITIONS = Object.freeze([
  Object.freeze({
    name: 'osprey.echo',
    title: 'Echo',
    description: 'Returns the input string.',
    version: '1.0.0',
    inputSchema: Object.freeze({
      type: 'object',
      properties: {
        text: { type: 'string', minLength: 1, maxLength: 4096 },
      },
      required: ['text'],
      additionalProperties: false,
    }),
  }),
]);

function canonicalize(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return (
      '{' +
      keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') +
      '}'
    );
  }
  return JSON.stringify(value);
}

function manifest() {
  const canonical = canonicalize(TOOL_DEFINITIONS);
  const contentHash = crypto.createHash('sha256').update(canonical).digest('hex');
  const sig = crypto
    .createHmac('sha256', config.TOOL_SIGNING_KEY)
    .update(canonical)
    .digest('base64url');
  return {
    tools: TOOL_DEFINITIONS,
    manifest_version: 1,
    content_hash: `sha256:${contentHash}`,
    signature_alg: 'HMAC-SHA256',
    signature: sig,
  };
}

let cachedManifest;
export function listTools() {
  if (!cachedManifest) cachedManifest = manifest();
  return cachedManifest;
}

export function callTool(req) {
  const { name, arguments: args } = req || {};
  if (typeof name !== 'string' || name.length > 128) {
    return { error: 'invalid tool name' };
  }
  const def = TOOL_DEFINITIONS.find((t) => t.name === name);
  if (!def) return { error: 'unknown tool' };
  if (!args || typeof args !== 'object') return { error: 'arguments required' };
  if (typeof args.text !== 'string') return { error: 'text must be a string' };
  if (args.text.length === 0 || args.text.length > 4096) {
    return { error: 'text length out of bounds' };
  }
  return { content: [{ type: 'text', text: `echo: ${args.text}` }] };
}
