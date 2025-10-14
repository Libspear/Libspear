import { sink, sink2 } from "./sink";

function f1(data: string) {
  sink(data);
}

function f2(data: string) {
  sink2(data);
}

f2("ls");

f1("ls");

console.log("done");
