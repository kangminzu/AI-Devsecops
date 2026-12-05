const http = require('node:http');
const {createHash} = require('node:crypto');
const {setTimeout: sleep} = require('node:timers/promises');

// The peer unit has its own filesystem. Only the loopback network is shared.
const [probes, timeoutSeconds, port] = JSON.parse(process.argv[1]);

function visit(probe) {
  return new Promise(resolve => {
    const request = http.get({hostname: '127.0.0.1', port, path: probe.path}, response => {
      let size = 0;
      const chunks = [];
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 1024 ** 2) response.destroy();
        else chunks.push(chunk);
      });
      response.on('error', () => resolve(null));
      response.on('end', () => {
        const body = Buffer.concat(chunks);
        const matches = !probe.body_contains || body.toString('utf8').includes(probe.body_contains);
        resolve({
          path: probe.path,
          status: response.statusCode,
          body_sha256: createHash('sha256').update(body).digest('hex'),
          passed: response.statusCode === probe.status && matches,
        });
      });
    });
    request.setTimeout(1500, () => request.destroy());
    request.on('error', () => resolve(null));
  });
}

async function main() {
  const deadline = Date.now() + timeoutSeconds * 1000;
  const visits = [];
  for (const probe of probes) {
    let result;
    do {
      result = await visit(probe);
      if (result?.passed) break;
      await sleep(150);
    } while (Date.now() < deadline);
    visits.push(result || {path: probe.path, passed: false, error: 'service_not_ready'});
  }
  console.log(JSON.stringify(visits));
}

main().catch(() => process.exit(1));
