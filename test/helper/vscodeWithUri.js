// A vscode mock like __mocks__/vscode.js, but with a real Uri (vscode-uri is the same
// implementation VS Code uses). Use it in tests that build or inspect URIs:
//   jest.mock('vscode', () => require('<path>/test/helper/vscodeWithUri'));
const { URI, Utils } = require('vscode-uri');

URI.joinPath = Utils.joinPath;

const Nothing = (() => {
  const fn = () => Nothing;
  fn.toString = fn.toLocaleString = fn[Symbol.toPrimitive] = () => '';
  fn.valueOf = () => false;
  return new Proxy(fn, {
    get: (o, key) => (Object.prototype.hasOwnProperty.call(o, key) ? o[key] : Nothing),
  });
})();

module.exports = new Proxy({ Uri: URI }, { get: (o, key) => (key in o ? o[key] : Nothing) });
