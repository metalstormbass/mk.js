const relayedMessages = ['event', 'life-update', 'position-update'];

class Game {
  constructor(id, gameCollection) {
    this._id = id;
    this._gameCollection = gameCollection;
    this._players = new Map();
  }

  getId() {
    return this._id;
  }

  addPlayer(player) {
    if (this._players.size === 2 || this._players.has(player)) {
      return false;
    }

    const onDisconnect = () => this._endGame(player);
    const handlers = new Map([['disconnect', onDisconnect]]);
    this._players.set(player, handlers);
    player.once('disconnect', onDisconnect);

    if (this._players.size === 2) {
      const [host, guest] = this._players.keys();
      this._relayMessages(host, guest);
      this._relayMessages(guest, host);
      host.emit('player-connected', 0);
    }

    return true;
  }

  _relayMessages(sender, recipient) {
    const handlers = this._players.get(sender);
    for (const message of relayedMessages) {
      const relay = (data) => recipient.emit(message, data);
      handlers.set(message, relay);
      sender.on(message, relay);
    }
  }

  _endGame(departingPlayer) {
    this._gameCollection.removeGame(this._id);
    for (const [player, handlers] of this._players) {
      for (const [message, handler] of handlers) {
        player.off(message, handler);
      }
    }

    const opponent = [...this._players.keys()].find((player) => player !== departingPlayer);
    this._players.clear();
    if (opponent) {
      opponent.disconnect();
    }
  }
}

class GameCollection {
  constructor() {
    this._games = new Map();
  }

  getGame(id) {
    return this._games.get(id);
  }

  createGame(id) {
    if (this._games.has(id)) {
      return false;
    }

    this._games.set(id, new Game(id, this));
    return true;
  }

  removeGame(id) {
    return this._games.delete(id);
  }
}

exports.GameCollection = GameCollection;
