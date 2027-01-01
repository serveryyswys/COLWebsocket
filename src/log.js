const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: Infinity };

/** 极简 JSON 行日志。只记录事件与元数据，不记录密钥、票据和消息正文。 */
export function createLogger(level = 'info') {
  const min = LEVELS[String(level).toLowerCase()] ?? LEVELS.info;
  const write = (lv, msg, fields) => {
    if (LEVELS[lv] < min) return;
    const line = { t: new Date().toISOString(), level: lv, msg };
    if (fields && typeof fields === 'object') {
      for (const [k, v] of Object.entries(fields)) {
        if (v !== undefined) line[k] = v;
      }
    }
    const out = JSON.stringify(line);
    if (lv === 'error' || lv === 'warn') process.stderr.write(out + '\n');
    else process.stdout.write(out + '\n');
  };
  return {
    debug: (m, f) => write('debug', m, f),
    info: (m, f) => write('info', m, f),
    warn: (m, f) => write('warn', m, f),
    error: (m, f) => write('error', m, f),
  };
}
