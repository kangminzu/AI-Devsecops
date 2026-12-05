const http = require('node:http');
const _ = require('lodash');
function summarize(values) { return _.sortBy(_.uniq(values)); }
module.exports = { summarize };
if (require.main === module) {
  http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/health') res.end(JSON.stringify({ status: 'ready' }));
    else if (req.url === '/demo') res.end(JSON.stringify({ values: summarize([3, 1, 3, 2]) }));
    else { res.statusCode = 404; res.end('{}'); }
  }).listen(Number(process.env.PORT || 8080), '0.0.0.0');
}
