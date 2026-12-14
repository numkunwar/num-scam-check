// Builds index.html by inlining src/engine.js into src/app.html
const fs = require('fs');
const app = fs.readFileSync(__dirname + '/src/app.html', 'utf8');
const engine = fs.readFileSync(__dirname + '/src/engine.js', 'utf8');
fs.writeFileSync(__dirname + '/index.html', app.replace('/*ENGINE*/', engine));
console.log('Built index.html');
