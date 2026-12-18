"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.runAlertsCli = runAlertsCli;
const fs = __importStar(require("fs"));
const ledger_js_1 = require("./ledger.js");
// `mcp-server alerts` prints the unresolved alerts from the last 24 hours. `alerts --hook` is the form a Claude Code
// PostToolUse hook runs: it prints nothing when there is nothing new, never fails, and each id shows at most once
// per 10 minutes. Its output is the JSON a hook uses to hand text to the agent.
async function runAlertsCli(args, out = (s) => { fs.writeSync(1, s); }) {
    if (args.includes("--hook")) {
        const lines = (0, ledger_js_1.hookLines)();
        if (lines.length) {
            out(JSON.stringify({ hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: lines.join("\n") } }) + "\n");
        }
        return 0;
    }
    if (args.length) {
        fs.writeSync(2, "Usage: mcp-server alerts [--hook]\n");
        return 2;
    }
    const lines = (0, ledger_js_1.listText)();
    out((lines.length ? `Unresolved alerts from the last 24 hours (detection id, risk, model, age):\n${lines.join("\n")}` : "No unresolved alerts from the last 24 hours.") + "\n");
    return 0;
}
