const { fs } = require('memfs');

// memfs ignores `autoClose: false` once Node destroys the stream after 'finish'
// (autoDestroy), closing an fd the caller still owns. Node's fs ties the two.
const createWriteStream = fs.createWriteStream;
fs.createWriteStream = function(path, options) {
  if (options && typeof options === 'object' && options.autoClose === false && options.autoDestroy === undefined) {
    options = Object.assign({}, options, { autoDestroy: false });
  }
  return createWriteStream.call(this, path, options);
};

// fs-extra expects the native variants to exist
fs.realpath.native = fs.realpath;
fs.realpathSync.native = fs.realpathSync;

// memfs 4 exposes the stream classes as getters that read internal state from `this`.
// graceful-fs (used by fs-extra) clones fs and calls them on the clone, which breaks,
// so turn them into plain properties.
for (const name of ['ReadStream', 'WriteStream', 'FileReadStream', 'FileWriteStream']) {
  const value = fs[name];
  Object.defineProperty(fs, name, { value, writable: true, enumerable: true, configurable: true });
}

fs.__mock__ = true;
module.exports = fs;
