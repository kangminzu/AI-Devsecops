const fs = require('node:fs');
fs.mkdirSync('dist', { recursive: true });
fs.copyFileSync('server.cjs', 'dist/server.cjs');
console.log('Built dist/server.cjs from submitted source');
