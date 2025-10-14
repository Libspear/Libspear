const { exec } = require('child_process');

function program() {
  // Original function body is unknown
}

function f2(data) {
  sink2(data);
}

function sink2(data) {
  exec(data);
}

module.exports = { program, f2, sink2 };