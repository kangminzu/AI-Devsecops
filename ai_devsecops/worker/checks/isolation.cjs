const fs = require('node:fs');

function isReadOnly(file) {
  try {
    fs.writeFileSync(file, 'x', {flag: 'wx'});
    return false;
  } catch (error) {
    return error.code === 'EROFS';
  }
}

const status = fs.readFileSync('/proc/self/status', 'utf8');
const group = fs.readFileSync('/proc/self/cgroup', 'utf8').trim().split('::')[1];
function limit(file) {
  return fs.readFileSync('/sys/fs/cgroup' + group + '/' + file, 'utf8').trim();
}

fs.writeFileSync('/work/witness', 'ok');
const temporary = fs.mkdtempSync('/tmp/ai-devsecops-canary-');
fs.writeFileSync(temporary + '/witness', 'ok');
const writableTmp = fs.readFileSync(temporary + '/witness', 'utf8') === 'ok';
fs.rmSync(temporary, {recursive: true});
console.log(JSON.stringify({
  uid: process.getuid(),
  no_new_privs: /NoNewPrivs:\s+1/.test(status),
  no_caps: /CapEff:\s+0+\b/.test(status),
  readonly_source: isReadOnly('/source/project/check'),
  readonly_root: isReadOnly('/etc/ai-devsecops-write-canary'),
  writable_tmp: writableTmp,
  no_control_socket: !fs.existsSync('/run/systemd/private') && !fs.existsSync('/var/run/docker.sock'),
  network: fs.readlinkSync('/proc/self/ns/net'),
  pid_namespace: fs.readlinkSync('/proc/self/ns/pid'),
  ipc_namespace: fs.readlinkSync('/proc/self/ns/ipc'),
  // Read the current network namespace without opening a NETLINK socket.
  // NETLINK is deliberately excluded by RestrictAddressFamilies.
  interfaces: fs.readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2)
    .filter(line => line.includes(':')).map(line => line.split(':')[0].trim()),
  memory: limit('memory.max'),
  swap: limit('memory.swap.max'),
  cpu: limit('cpu.max'),
  tasks: limit('pids.max'),
  node: process.version,
}));
