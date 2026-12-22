#!/usr/bin/env node
// Separate from MCP stdio. One short-lived Codex hook process per event.
"use strict";
const { connect } = require("node:net");
const { lstatSync } = require("node:fs");
const { dirname, basename } = require("node:path");

const failure = JSON.stringify({ systemMessage: "Arkheia could not assess this event. Check the local hook session." });

async function forward(path) {
    if (!path || basename(path) !== "events.sock" || !process.getuid) throw Error();
    const dir = lstatSync(dirname(path));
    const endpoint = lstatSync(path);
    if (!dir.isDirectory() || (dir.mode & 0o077) || dir.uid !== process.getuid()
        || !endpoint.isSocket() || endpoint.uid !== process.getuid()) throw Error();

    const socket = connect(path);
    socket.setTimeout(15000, () => socket.destroy(Error()));
    const response = (async () => {
        let reply = "";
        socket.setEncoding("utf8");
        for await (const part of socket) reply += part;
        const { systemMessage } = JSON.parse(reply);
        return JSON.stringify(typeof systemMessage === "string" ? { systemMessage } : {});
    })().catch(() => failure);
    try {
        const data = [];
        let length = 0;
        for await (const chunk of process.stdin) {
            length += chunk.length;
            if (length > 8 * 1024 * 1024) throw Error();
            data.push(chunk);
        }
        const input = JSON.parse(Buffer.concat(data).toString("utf8"));
        const event = {};
        for (const field of ["hook_event_name", "session_id", "turn_id", "model", "agent_id", "source",
            "prompt", "tool_use_id", "parent_tool_use_id", "tool_name", "tool_input", "tool_response"]) {
            if (Object.hasOwn(input, field)) event[field] = input[field];
        }
        socket.end(JSON.stringify(event));
    } catch {
        socket.end("{}");
    }
    return response;
}

forward(process.argv[2]).then(
    result => process.stdout.write(result + "\n"),
    () => process.stdout.write(failure + "\n"),
);
