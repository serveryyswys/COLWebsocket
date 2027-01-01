/**
 * 命令行入口：colws start | keygen | version | help
 */
import { loadConfig, describeConfig, VERSION, DEFAULT_PORT } from './config.js';
import { createColServer } from './app.js';
import { randomToken } from './crypto.js';

const USAGE = [
  'COLWebsocket ' + VERSION + ' — CCH Open LightGroup Websocket',
  '',
  '用法：',
  '  colws start          启动服务（读取 COL_* 环境变量）',
  '  colws keygen         生成 COL_APP_SECRET 与 COL_CLUSTER_SECRET',
  '  colws version        输出版本号',
  '  colws help           显示这份帮助',
  '',
  '常用环境变量：',
  '  COL_APP_SECRET       必填，站点与 WS 服务器共享的密钥（≥16 字符）',
  '  COL_CLUSTER_SECRET   集群节点间共享的密钥（不填则同 COL_APP_SECRET）',
  '  COL_PORT             监听端口，默认 ' + DEFAULT_PORT,
  '  COL_PUBLIC_URL       对外地址，如 wss://ws.example.com',
  '  COL_PEERS            集群里其他节点地址，逗号分隔',
  '  COL_ALLOWED_HOSTS    允许的 Host 列表，逗号分隔',
  '  COL_ALLOWED_ORIGINS  允许的浏览器 Origin 列表，逗号分隔',
  '  COL_TRUST_PROXY      1 表示信任反代传来的 X-Forwarded-*',
  '',
  '完整说明见 README.md 与 docs/PROTOCOL.md。',
  '',
].join('\n');

export async function run(argv = process.argv.slice(2), env = process.env) {
  const cmd = String(argv[0] || 'start').toLowerCase();
  if (cmd === 'version' || cmd === '--version' || cmd === '-v') { process.stdout.write(VERSION + '\n'); return 0; }
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') { process.stdout.write(USAGE); return 0; }
  if (cmd === 'keygen') {
    process.stdout.write('COL_APP_SECRET=' + randomToken(32) + '\n');
    process.stdout.write('COL_CLUSTER_SECRET=' + randomToken(32) + '\n');
    return 0;
  }
  if (cmd !== 'start') { process.stderr.write('不认识的命令：' + cmd + '\n\n' + USAGE); return 2; }

  let config;
  try { config = loadConfig(env); } catch (e) { process.stderr.write('[colws] 配置有误：' + e.message + '\n'); return 1; }
  const col = createColServer(config);
  try { await col.listen(); } catch (e) { process.stderr.write('[colws] 启动失败：' + e.message + '\n'); return 1; }
  const addr = col.address();
  col.log.info('listening', { ...describeConfig(config), port: typeof addr === 'object' && addr ? addr.port : config.port });
  process.stdout.write('COLWebsocket ' + VERSION + ' 已启动：http' + (config.tlsCert ? 's' : '') + '://' + config.host + ':' + (typeof addr === 'object' && addr ? addr.port : config.port) + '\n');

  let stopping = false;
  const shutdown = async (sig) => {
    if (stopping) return; stopping = true;
    col.log.info('shutting down', { sig });
    try { await col.close(); } catch {}
    process.exit(0);
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  return col;
}
