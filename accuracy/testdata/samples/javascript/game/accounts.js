const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const settings = require('./settings.json');

const ROUNDS = 12;
const ISSUER = 'https://play.example.com';

class AccountError extends Error {}

class Accounts {
  constructor(players, keys) {
    this.players = players;
    this.keys = keys;
  }

  async register(form) {
    if (await this.players.findByName(form.name)) {
      throw new AccountError('that name is taken');
    }
    const secret = await bcrypt.hash(form.password, ROUNDS);
    return this.players.insert({
      name: form.name,
      secret,
      rank: 0,
      signature: form.signatureMove,
    });
  }

  async login(name, password) {
    const player = await this.players.findByName(name);
    if (!player || !(await bcrypt.compare(password, player.secret))) {
      throw new AccountError('wrong name or password');
    }
    const claims = { sub: player.id, rank: player.rank };
    return jwt.sign(claims, this.keys.private, { algorithm: 'RS256', expiresIn: '2h' });
  }

  playerFrom(ticket) {
    return jwt.verify(ticket, this.keys.public, { algorithms: ['RS256'], issuer: ISSUER });
  }

  // Shown to the makers of add-ons on the page for developers.
  describe() {
    return {
      issuer: ISSUER,
      ticket_types: ['RS256'],
      ticket_hours: 2,
    };
  }

  inviteLink(player, team) {
    const invite = jwt.sign({ from: player.id, team }, settings.inviteSecret, {
      algorithm: settings.inviteAlgorithm,
      expiresIn: '7d',
    });
    return `${ISSUER}/join?invite=${invite}`;
  }
}

module.exports = { AccountError, Accounts };
