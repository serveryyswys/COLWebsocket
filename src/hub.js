/**
 * 本节点的订阅表：只存在内存里，节点重启后由客户端重连重新订阅。
 * 频道名按精确匹配；票据里的订阅许可可以用结尾的 * 表示前缀。
 */
export function channelAllowed(patterns, channel) {
  for (const p of patterns) {
    if (p === channel) return true;
    if (p.endsWith('*') && channel.startsWith(p.slice(0, -1))) return true;
  }
  return false;
}

export function validChannel(channel) {
  return typeof channel === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$/.test(channel);
}

export function validPattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 128) return false;
  if (pattern.endsWith('*')) return validChannel(pattern.slice(0, -1) + 'x');
  return validChannel(pattern);
}

export class Hub {
  constructor() {
    /** @type {Map<string, {id:string, ws:import('ws').WebSocket, subs:Set<string>, send:(s:string)=>void}>} */
    this.clients = new Map();
  }

  add(client) { this.clients.set(client.id, client); }
  remove(id) { this.clients.delete(id); }
  get size() { return this.clients.size; }

  subscribe(client, channel) { client.subs.add(channel); }
  unsubscribe(client, channel) { client.subs.delete(channel); }

  /** 投递给本节点订阅了这个频道的客户端，返回送达的客户端数 */
  publish(event) {
    let n = 0;
    for (const c of this.clients.values()) {
      if (c.ws.readyState !== 1) continue;
      let hit = false;
      for (const ch of c.subs) {
        if (ch === event.channel || (ch.endsWith('*') && event.channel.startsWith(ch.slice(0, -1)))) { hit = true; break; }
      }
      if (!hit) continue;
      c.send(JSON.stringify({ op: 'event', id: event.id, channel: event.channel, event: event.event, data: event.data, ts: event.ts, node: event.node }));
      n++;
    }
    return n;
  }
}
