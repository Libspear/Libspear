import { exec } from "child_process";

export function sink(data: string) {
  exec(data);
}

export function sink2(data: string) {
  exec(data);
}
