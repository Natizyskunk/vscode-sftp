// Minimal SFTP server on ssh2's Server, serving a local directory.
// Used by the integration tests only. Accepts user "user" / password "pass".
const fs = require('fs');
const path = require('path');
const { Server, utils } = require('ssh2');
const { STATUS_CODE, flagsToString } = utils.sftp;

/** Start a server for `root` on a free port. */
function startServer(root) {
  const hostKey = utils.generateKeyPairSync('ed25519').private;
  const stats = { maxOpenHandles: 0 };

  const server = new Server({ hostKeys: [hostKey] }, client => {
    // Without this, Nagle's algorithm and delayed ACKs add ~40 ms to every SFTP request
    // on localhost, which makes the tests slow.
    client.setNoDelay(true);
    client.on('authentication', ctx => {
      // "mfa" logs in with keyboard-interactive in two rounds: password, then a code.
      if (ctx.username === 'mfa') {
        if (ctx.method !== 'keyboard-interactive') return ctx.reject(['keyboard-interactive']);
        stats.mfaRounds = 0;
        ctx.prompt([{ prompt: 'Password: ', echo: false }], ([password]) => {
          stats.mfaRounds += 1;
          if (password !== 'pass') return ctx.reject();
          ctx.prompt([{ prompt: 'Verification code: ', echo: true }], ([code]) => {
            stats.mfaRounds += 1;
            return code === '123456' ? ctx.accept() : ctx.reject();
          });
        });
        return;
      }
      if (ctx.method === 'password' && ctx.username === 'user' && ctx.password === 'pass') return ctx.accept();
      ctx.reject(['password']);
    });
    client.on('error', () => undefined);
    client.on('ready', () => {
      client.on('session', accept => {
        const session = accept();
        session.on('sftp', acceptSftp => {
          const sftp = acceptSftp();
          const handles = new Map();
          let next = 1;
          const real = p => path.join(root, p);
          const newHandle = value => {
            const id = next++;
            handles.set(id, value);
            stats.maxOpenHandles = Math.max(stats.maxOpenHandles, handles.size);
            const buf = Buffer.alloc(4);
            buf.writeUInt32BE(id);
            return buf;
          };
          const getHandle = buf => (buf.length === 4 ? handles.get(buf.readUInt32BE(0)) : undefined);
          const fail = (reqid, err) =>
            sftp.status(reqid, err && err.code === 'ENOENT' ? STATUS_CODE.NO_SUCH_FILE
              : err && (err.code === 'EACCES' || err.code === 'EPERM') ? STATUS_CODE.PERMISSION_DENIED
              : STATUS_CODE.FAILURE, err && err.message);
          const ok = reqid => sftp.status(reqid, STATUS_CODE.OK);
          const attrs = st => ({ mode: st.mode, uid: st.uid, gid: st.gid, size: st.size,
            atime: Math.floor(st.atimeMs / 1000), mtime: Math.floor(st.mtimeMs / 1000) });
          const setAttrs = (target, a, byFd) => {
            if (a.mode !== undefined) (byFd ? fs.fchmodSync : fs.chmodSync)(target, a.mode & 0o7777); // eslint-disable-line no-bitwise
            if (a.atime !== undefined && a.mtime !== undefined) (byFd ? fs.futimesSync : fs.utimesSync)(target, a.atime, a.mtime);
          };
          const run = (reqid, fn) => { try { fn(); } catch (e) { fail(reqid, e); } };

          sftp.on('OPEN', (reqid, filename, flags, a) => run(reqid, () => {
            const fd = fs.openSync(real(filename), flagsToString(flags), a && a.mode !== undefined ? a.mode : 0o644);
            sftp.handle(reqid, newHandle({ fd }));
          }));
          sftp.on('READ', (reqid, handle, offset, length) => run(reqid, () => {
            const h = getHandle(handle);
            const buf = Buffer.alloc(length);
            const n = fs.readSync(h.fd, buf, 0, length, offset);
            if (n === 0) sftp.status(reqid, STATUS_CODE.EOF);
            else sftp.data(reqid, buf.subarray(0, n));
          }));
          sftp.on('WRITE', (reqid, handle, offset, data) => run(reqid, () => {
            fs.writeSync(getHandle(handle).fd, data, 0, data.length, offset);
            ok(reqid);
          }));
          sftp.on('CLOSE', (reqid, handle) => run(reqid, () => {
            const h = getHandle(handle);
            if (!h) throw new Error('bad handle');
            if (h.fd !== undefined) fs.closeSync(h.fd);
            handles.delete(handle.readUInt32BE(0));
            ok(reqid);
          }));
          sftp.on('FSTAT', (reqid, handle) => run(reqid, () => sftp.attrs(reqid, attrs(fs.fstatSync(getHandle(handle).fd)))));
          sftp.on('STAT', (reqid, p) => run(reqid, () => sftp.attrs(reqid, attrs(fs.statSync(real(p))))));
          sftp.on('LSTAT', (reqid, p) => run(reqid, () => sftp.attrs(reqid, attrs(fs.lstatSync(real(p))))));
          sftp.on('FSETSTAT', (reqid, handle, a) => run(reqid, () => { setAttrs(getHandle(handle).fd, a, true); ok(reqid); }));
          sftp.on('SETSTAT', (reqid, p, a) => run(reqid, () => { setAttrs(real(p), a, false); ok(reqid); }));
          sftp.on('OPENDIR', (reqid, p) => run(reqid, () => {
            const names = fs.readdirSync(real(p));
            sftp.handle(reqid, newHandle({ dir: real(p), names, done: false }));
          }));
          sftp.on('READDIR', (reqid, handle) => run(reqid, () => {
            const h = getHandle(handle);
            if (h.done) return sftp.status(reqid, STATUS_CODE.EOF);
            h.done = true;
            sftp.name(reqid, h.names.map(name => {
              const st = fs.lstatSync(path.join(h.dir, name));
              return { filename: name, longname: name, attrs: attrs(st) };
            }));
          }));
          sftp.on('MKDIR', (reqid, p) => run(reqid, () => { fs.mkdirSync(real(p)); ok(reqid); }));
          sftp.on('RMDIR', (reqid, p) => run(reqid, () => { fs.rmdirSync(real(p)); ok(reqid); }));
          sftp.on('REMOVE', (reqid, p) => run(reqid, () => { fs.unlinkSync(real(p)); ok(reqid); }));
          sftp.on('RENAME', (reqid, from, to) => run(reqid, () => {
            if (fs.existsSync(real(to))) throw Object.assign(new Error('exists'), { code: 'EEXIST' });
            fs.renameSync(real(from), real(to)); ok(reqid);
          }));
          sftp.on('READLINK', (reqid, p) => run(reqid, () => sftp.name(reqid, [{ filename: fs.readlinkSync(real(p)), longname: '', attrs: {} }])));
          sftp.on('SYMLINK', (reqid, linkPath, targetPath) => run(reqid, () => { fs.symlinkSync(targetPath, real(linkPath)); ok(reqid); }));
          sftp.on('REALPATH', (reqid, p) => sftp.name(reqid, [{ filename: path.posix.resolve('/', p), longname: '', attrs: {} }]));
        });
      });
    });
  });

  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () =>
      resolve({
        port: server.address().port,
        stats,
        close: () => new Promise(done => server.close(() => done())),
      })
    )
  );
}

module.exports = { startServer };
