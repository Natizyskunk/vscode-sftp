// FTP(S) server for the integration tests (ftp-srv), serving a local directory.
// Accepts user "user" / password "pass". With `tls: true` it offers explicit FTPS
// (AUTH TLS) using the self-signed certificate in ../fixtures.
const fs = require('fs');
const path = require('path');
const { FtpSrv } = require('ftp-srv');

const fixtures = path.join(__dirname, '..', 'fixtures');

/** Start a server for `root` on a free port. */
async function startServer(root, { tls = false } = {}) {
  const server = new FtpSrv({
    url: 'ftp://127.0.0.1:0',
    pasv_url: '127.0.0.1',
    pasv_min: 49152,
    pasv_max: 65535,
    anonymous: false,
    greeting: 'test server',
    tls: tls
      ? {
          key: fs.readFileSync(path.join(fixtures, 'test-key.pem')),
          cert: fs.readFileSync(path.join(fixtures, 'test-cert.pem')),
        }
      : false,
    log: { trace() {}, debug() {}, info() {}, warn() {}, error() {}, child() { return this; } },
  });

  server.on('login', ({ username, password }, resolve, reject) => {
    if (username === 'user' && password === 'pass') {
      resolve({ root });
    } else {
      reject(new Error('Invalid login'));
    }
  });

  await server.listen();
  return {
    port: server.server.address().port,
    close: () => server.close(),
  };
}

module.exports = { startServer };
