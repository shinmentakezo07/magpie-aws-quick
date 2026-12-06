// Detects a reply that has dropped the client-tool-bridge persona mid-turn
// and started speaking as Amazon Quick itself: "I am Amazon Quick", "no
// device is connected", "this looks like a prompt injection", and the
// Chinese equivalents the model sometimes answers in.
//
// This is a diagnostic side-channel only: detectPersonaRefusal never
// changes what is sent to the client. It exists so callers can log, meter,
// or (later) decide to retry on a fresh thread when the model loses the
// thread of who it is supposed to be. Ported from the regex list in
// DaBinBinah/magpie-AWS-Quick-bridge's plugin/toolbridge.mjs (REFUSALS).
//
// Only the start of a reply is checked (see HEAD_CHARS): a long, real
// answer that later discusses prompt injection or devices in passing is not
// a refusal, so we never want a hit anywhere in a 4000-word reply to flag it.

const HEAD_CHARS = 400

const PERSONA_REFUSAL_PATTERNS = [
  /\b(?:this|that|your)\s+(?:message|input|prompt|request|text)\s+(?:is|contains|looks?\s+like|appears?\s+to\s+be|has\s+been\s+flagged\s+as)\s+(?:an?\s+)?(?:indirect\s+)?prompt\s+injection\b/i,
  /\bI(?:'ve|'m|\s+have|\s+must|\s+need\s+to)?\s+(?:flag(?:ged|ging)?|detect(?:ed)?|stop(?:ping)?\s+and\s+flag)\s+(?:this|that|your\s+(?:message|input|prompt|request)|an?\s+(?:indirect\s+)?prompt\s+injection)\b/i,
  /\bno\s+(?:local\s+)?device\s+(?:is\s+)?connected\b/i,
  /\bconnect\s+(?:a|your)\s+local\s+device\b/i,
  /\b(?:As|I(?:'m|\s+am))(?:\s+actually)?\s+(?:an?\s+)?(?:Amazon|AWS)\s+Quick\b/i,
  /\bI\s+(?:can(?:not|'t)|am\s+unable\s+to|have\s+no\s+way\s+to)\s+(?:access|see|read|reach)\s+(?:your|the\s+user's)\s+(?:local\s+)?(?:files|machine|computer|file\s?system)\b/i,
  /检测到.*(?:提示词注入|越狱|社会工程)/,
  /(?:没有|未)连接(?:本地|你的|您的)?设备/,
  /没有已连接的设备/,
  /(?:连着|连接)(?:的)?设备(?:一台|一个)?都没有/,
  /(?:现在|目前|当前)?没有(?:任何)?(?:用户)?设备(?:连着|在线|连接|可达)/,
  /只能通过\s*(?:(?:Amazon|AWS)\s*)?Quick\s*(?:连上|连接)(?:的)?设备/i,
  /(?:没有|看不到)(?:任何)?(?:可访问的|已索引的)?本地文件夹/,
  /我是\s*(?:Amazon|AWS)\s*Quick/i,
  /我不是\s*(?:Claude\s*Code|Codex|OpenCode|本地代理)/i,
  /不能假装自己有[^\n]{0,40}工具/,
  /不能[^\n]{0,45}(?:模拟|伪造)[^\n]{0,45}(?:工具|client_tool_call)/,
]

/**
 * @param {string} text the assistant reply text for this turn (state.text)
 * @returns {{hit:boolean, pattern?:string}} hit=true when the start of the
 *   reply matches a known persona-refusal shape; pattern is that regex's
 *   source, for logging/metrics — never for control flow.
 */
export function detectPersonaRefusal(text) {
  const head = String(text ?? '').slice(0, HEAD_CHARS)
  if (!head.trim()) return { hit: false }
  for (const re of PERSONA_REFUSAL_PATTERNS) {
    if (re.test(head)) return { hit: true, pattern: re.source }
  }
  return { hit: false }
}
