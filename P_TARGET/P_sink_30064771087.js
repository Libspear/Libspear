const { exec } = require('child_process');

function f1(data) {
  sink(data);
}

function sink(data) {
  exec(data);
}

function f2(data) {
  sink2(data);
}

function sink2(data) { /* Do nothing */ }

module.exports = { f1, f2, sink, sink2 };