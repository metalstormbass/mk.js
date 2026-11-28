const { createServer } = require('node:http');
const { join } = require('node:path');
const compression = require('compression');
const dotenv = require('dotenv');
const express = require('express');
const morgan = require('morgan');
const { Server } = require('socket.io');
const { GameCollection } = require('./games');

const Responses = {
  SUCCESS: 0,
  GAME_EXISTS: 1,
  GAME_NOT_EXISTS: 2,
  GAME_FULL: 3
};

function createGameServer({ logRequests = false } = {}) {
  const app = express();
  if (logRequests) {
    app.use(morgan(':method :status :response-time ms'));
  }
  app.use(compression());
  app.use(express.static(join(__dirname, '..', 'game')));

  const server = createServer(app);
  const io = new Server(server);
  const games = new GameCollection();

  io.on('connection', (socket) => {
    socket.on('create-game', (gameName) => {
      if (!games.createGame(gameName)) {
        socket.emit('response', Responses.GAME_EXISTS);
        return;
      }

      games.getGame(gameName).addPlayer(socket);
      socket.emit('response', Responses.SUCCESS);
    });

    socket.on('join-game', (gameName) => {
      const game = games.getGame(gameName);
      if (!game) {
        socket.emit('response', Responses.GAME_NOT_EXISTS);
        return;
      }

      const response = game.addPlayer(socket) ? Responses.SUCCESS : Responses.GAME_FULL;
      socket.emit('response', response);
    });
  });

  return { server, io };
}

if (require.main === module) {
  dotenv.config({ path: join(__dirname, '.env') });
  const port = Number(process.env.PORT ?? '55555');
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer from 1 to 65535');
  }
  const { server } = createGameServer({ logRequests: true });
  server.listen(port);
}

module.exports = { createGameServer };
