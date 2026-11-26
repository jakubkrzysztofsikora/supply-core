const { writeFileSync } = require('node:fs');

writeFileSync('install-marker.txt', 'lifecycle script ran\n', { flag: 'wx' });
