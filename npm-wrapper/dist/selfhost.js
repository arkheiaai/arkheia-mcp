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
exports.isSelfhostModel = isSelfhostModel;
exports.run_endpoint = run_endpoint;
const crypto = __importStar(require("crypto"));
const assessment_js_1 = require("./assessment.js");
const egress_js_1 = require("./egress.js");
const endpoints_js_1 = require("./endpoints.js");
const feedback_js_1 = require("./feedback.js");
const providers_js_1 = require("./providers.js");
const DETECT_TIMEOUT_MS = 60 * 1000;
const ENDPOINT_TIMEOUT_MS = 180 * 1000;
function isSelfhostModel(model) {
    return endpoints_js_1.SELFHOST_MODELS.includes(model);
}
function failed(model, prompt, error, note) {
    return {
        response: "", model, prompt_hash: crypto.createHash('sha256').update(prompt).digest('hex'), error,
        arkheia: (0, feedback_js_1.withReportability)({ ...(0, assessment_js_1.notAssessed)("provider_error"), error: note }),
    };
}
/**
 * Call the user's own saved server from this machine, then ask the Arkheia hosted service to check the reply.
 * What is sent to Arkheia: the reply, its token log-probabilities and token counts. The server key never leaves
 * this machine except to the server's own address. Anything missing or wrong is reported as not checked, never LOW.
 */
async function run_endpoint(prompt, model, mode, hostedUrl, arkheiaKey, endpoints, maxTokens = endpoints_js_1.RUN_MAX_TOKENS) {
    if ((0, providers_js_1.modelNameError)(model, false))
        return failed("", prompt, "invalid_model_name", "not_checked_invalid_model_name");
    if (!isSelfhostModel(model)) {
        return failed(model, prompt, "Only DeepSeek V4.1 Flash (deepseek-ai/DeepSeek-V4.1-Flash-1214) can be checked on your own server for now.", "not_checked_model_not_supported");
    }
    const entry = (endpoints ?? (0, endpoints_js_1.loadEndpoints)())[model];
    if (!entry) {
        return failed(model, prompt, "No server is saved for this model. Run: npx @arkheia/mcp-server endpoint set --model " + model + " --base-url URL --server-model NAME", "not_checked_no_endpoint_saved");
    }
    if (!arkheiaKey) {
        return failed(model, prompt, "ARKHEIA_API_KEY not set: your reply is checked by the Arkheia hosted service, which needs your Arkheia key (free at https://app.arkheia.ai/signup).", "not_checked_no_arkheia_key");
    }
    if (!(0, egress_js_1.isSecureHostedUrl)(hostedUrl)) {
        return failed(model, prompt, "The configured Arkheia URL is not https, so nothing was sent.", "not_checked_insecure_hosted_url");
    }
    if ((0, egress_js_1.isArkheiaHostedOrigin)(entry.base_url, hostedUrl)) {
        return failed(model, prompt, "The saved server address is an Arkheia address, so nothing was sent.", "not_checked_endpoint_address_not_usable");
    }
    const promptHash = crypto.createHash('sha256').update(prompt).digest('hex');
    const r = await (0, endpoints_js_1.callEndpoint)(entry, prompt, maxTokens, ENDPOINT_TIMEOUT_MS);
    if (!r.ok) {
        if (r.content === undefined)
            return failed(model, prompt, `Your server: ${r.plain}.`, `not_checked_${r.code}`);
        // The reply arrived but the numbers a check needs did not: return the reply, unchecked.
        return {
            response: r.content, model, prompt_hash: promptHash, error: null,
            arkheia: (0, feedback_js_1.withReportability)({ ...(0, assessment_js_1.notAssessed)("provider_error"), error: `not_checked_${r.code}`, host_confirmation: "unconfirmed" }),
        };
    }
    const base = { response: r.content, model, prompt_hash: promptHash, usage: r.data.usage || {}, error: null };
    const unchecked = (reason, note) => ({ ...base, arkheia: (0, feedback_js_1.withReportability)({ ...(0, assessment_js_1.notAssessed)(reason), error: note, host_confirmation: "unconfirmed" }) });
    if (mode !== "code")
        return unchecked("screening_disabled", "not_checked_mode_code_needed");
    if ((0, assessment_js_1.finishFromOpenAICompatible)(r.data) !== "complete")
        return unchecked("incomplete_response", "not_checked_reply_did_not_finish_normally");
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), DETECT_TIMEOUT_MS);
    try {
        const resp = await fetch(`${hostedUrl.replace(/\/+$/, "")}/v1/detect`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "x-arkheia-key": arkheiaKey,
                "X-Arkheia-Served-By": "selfhost-openai",
                "X-Arkheia-Mode": "code",
            },
            body: JSON.stringify({
                model,
                response: r.content,
                logprobs: r.logprobs,
                signals: { reasoning_tokens: r.reasoning_tokens, completion_tokens: r.completion_tokens },
            }),
            redirect: "error", // the Arkheia key is never re-sent to wherever a redirect points
            signal: controller.signal,
        });
        clearTimeout(timeoutId);
        if (!resp.ok) {
            const note = resp.status === 401 ? "not_checked_arkheia_key_rejected"
                : resp.status === 429 ? "not_checked_rate_or_monthly_limit"
                    : `not_checked_hosted_http_${resp.status}`;
            return unchecked("provider_error", note);
        }
        const block = await resp.json();
        const wellFormed = block !== null && typeof block === "object" && !Array.isArray(block);
        if (!wellFormed)
            return unchecked("unknown", "not_checked_no_verdict_returned");
        const band = block.risk !== undefined ? "risk" : "risk_level";
        const id = typeof block.detection_id === "string" && /^[A-Za-z0-9_.:-]{1,100}$/.test(block.detection_id) ? { detection_id: block.detection_id } : {};
        const hc = typeof block.host_confirmation === "string" && /^[a-z_-]{1,32}$/.test(block.host_confirmation) ? block.host_confirmation : "unconfirmed";
        const arkheia = (0, assessment_js_1.applyAssessment)({ ...id, source: "hosted", host_confirmation: hc }, (0, assessment_js_1.assessmentFromDetector)(block, band, model));
        delete arkheia.confidence; // no public surface carries a confidence number
        return { ...base, arkheia: (0, feedback_js_1.withReportability)(arkheia) };
    }
    catch (e) {
        clearTimeout(timeoutId);
        void e;
        return unchecked("provider_error", "not_checked_hosted_unreachable");
    }
}
