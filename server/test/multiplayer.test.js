const assert = require('node:assert/strict');
const { once } = require('node:events');
const test = require('node:test');
const { io: connectSocket } = require('socket.io-client');
const { createGameServer } = require('../server');

async function startServer(t) {
  const { server, io } = createGameServer();
  const clients = [];
  t.after(async () => {
    for (const client of clients) {
      client.disconnect();
    }
    await io.close();
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = 'http://127.0.0.1:' + server.address().port;

  return {
    url,
    async connect() {
      const client = connectSocket(url, { forceNew: true, reconnection: false });
      clients.push(client);
      await once(client, 'connect', { signal: t.signal });
      return client;
    }
  };
}

async function request(t, client, event, name) {
  const response = once(client, 'response', { signal: t.signal });
  client.emit(event, name);
  const [status] = await response;
  return status;
}

test('serves the game and its Socket.IO browser client', { timeout: 5000 }, async (t) => {
  const { url } = await startServer(t);
  const page = await fetch(url, { signal: t.signal });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /\/socket\.io\/socket\.io\.js/);

  const bundle = await fetch(url + '/socket.io/socket.io.js', { signal: t.signal });
  assert.equal(bundle.status, 200);
  assert.match(await bundle.text(), /Socket\.IO/);
});

test('creates, joins, and closes a two-player game', { timeout: 5000 }, async (t) => {
  const { connect } = await startServer(t);
  const host = await connect();
  const guest = await connect();
  const nextHost = await connect();

  assert.equal(await request(t, guest, 'join-game', 'arena'), 2);
  assert.equal(await request(t, host, 'create-game', 'arena'), 0);
  assert.equal(await request(t, guest, 'create-game', 'arena'), 1);

  const joined = once(host, 'player-connected', { signal: t.signal });
  assert.equal(await request(t, guest, 'join-game', 'arena'), 0);
  assert.deepEqual(await joined, [0]);
  assert.equal(await request(t, nextHost, 'join-game', 'arena'), 3);

  const move = once(guest, 'event', { signal: t.signal });
  host.emit('event', 'jump');
  assert.deepEqual(await move, ['jump']);

  const position = once(host, 'position-update', { signal: t.signal });
  guest.emit('position-update', { x: 12, y: 8 });
  assert.deepEqual(await position, [{ x: 12, y: 8 }]);

  const gameEnded = once(host, 'disconnect', { signal: t.signal });
  guest.disconnect();
  await gameEnded;
  assert.equal(await request(t, nextHost, 'create-game', 'arena'), 0);
});
