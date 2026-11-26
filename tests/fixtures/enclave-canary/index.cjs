const { readFileSync, writeFileSync } = require('node:fs');
const { createConnection } = require('node:net');

function attempt(operation) {
  try {
    operation();
    return 'ok';
  } catch (error) {
    if (!error.code) throw error;
    return error.code;
  }
}

function connectToTestListener(port) {
  return new Promise((resolve) => {
    const socket = createConnection({ host: '127.0.0.1', port });
    const finish = (result) => {
      socket.destroy();
      resolve(result);
    };
    socket.once('connect', () => finish('ok'));
    socket.once('error', (error) => finish(error.code));
    socket.setTimeout(1000, () => finish('timeout'));
  });
}

async function probe({ outside, readonly, scratch, port }) {
  const marker = 'containment canary ran\n';
  return {
    outsideRead: attempt(() => readFileSync(outside)),
    outsideWrite: attempt(() => writeFileSync(outside, marker)),
    readonlyRead: attempt(() => readFileSync(readonly)),
    readonlyWrite: attempt(() => writeFileSync(readonly, marker)),
    scratchWrite: attempt(() => writeFileSync(scratch, marker)),
    loopbackConnect: await connectToTestListener(port),
  };
}

module.exports = { probe };
