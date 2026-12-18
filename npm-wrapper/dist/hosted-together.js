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
exports.HOSTED_TOGETHER_MODELS = void 0;
exports.isHostedTogetherModel = isHostedTogetherModel;
exports.run_together_hosted = run_together_hosted;
const crypto = __importStar(require("crypto"));
const assessment_js_1 = require("./assessment.js");
const egress_js_1 = require("./egress.js");
const providers_js_1 = require("./providers.js");
const feedback_js_1 = require("./feedback.js");
/**
 * Together models that are checked by sending the request THROUGH the hosted Arkheia service (an
 * OpenAI-compatible chat completions route), because the check reads figures in the provider's own
 * response that a text-only verify never sees. Every other model goes direct to Together.
 */
exports.HOSTED_TOGETHER_MODELS = ["deepseek-ai/DeepSeek-V4.1-Flash-1214"];
const TIMEOUT_MS = 60 * 1000;
function isHostedTogetherModel(model) {
    return exports.HOSTED_TOGETHER_MODELS.includes(model);
}
function endpoint(hostedUrl) {
    const base = hostedUrl.replace(/\/+$/, "");
    return base.endsWith("/v1") ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
}
function failed(model, prompt, error, note) {
    return {
        response: "", model, prompt_hash: crypto.createHash('sha256').update(prompt).digest('hex'), error,
        arkheia: (0, feedback_js_1.withReportability)({ ...(0, assessment_js_1.notAssessed)("provider_error"), error: note }),
    };
}
/**
 * Call a hosted-route Together model through the Arkheia hosted service and build the tool result from
 * the `arkheia` block it returns. Neither key is ever logged or returned. A missing, malformed or
 * unassessed block is reported as not checked, never as LOW.
 */
async function run_together_hosted(prompt, model, mode, hostedUrl, arkheiaKey, maxTokens = 2048) {
    if ((0, providers_js_1.modelNameError)(model, false))
        return failed("", prompt, "invalid_model_name", "not_checked_invalid_model_name");
    const togetherKey = process.env.TOGETHER_API_KEY;
    if (!togetherKey)
        return failed(model, prompt, "TOGETHER_API_KEY not set", "not_checked_no_together_key");
    if (!arkheiaKey) {
        return failed(model, prompt, "ARKHEIA_API_KEY not set: this model is checked through the Arkheia hosted service, which needs your Arkheia key (free at https://app.arkheia.ai/signup).", "not_checked_no_arkheia_key");
    }
    if (!(0, egress_js_1.isSecureHostedUrl)(hostedUrl)) {
        return failed(model, prompt, "The configured Arkheia URL is not https, so neither key was sent.", "not_checked_insecure_hosted_url");
    }
    const headers = {
        "Content-Type": "application/json",
        "x-arkheia-key": arkheiaKey,
        "X-Together-Key": togetherKey,
    };
    if (mode === "code")
        headers["X-Arkheia-Mode"] = "code";
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
        const resp = await fetch(endpoint(hostedUrl), {
            method: "POST",
            headers,
            body: JSON.stringify({ model, max_tokens: maxTokens, messages: [{ role: "user", content: prompt }] }),
            redirect: "error", // the keys are never re-sent to wherever a redirect points
            signal: controller.signal,
        });
        clearTimeout(timeoutId);
        if (!resp.ok) {
            if (resp.status === 429) {
                let body = "";
                try {
                    body = await resp.text();
                }
                catch { /* unreadable body: use the generic message */ }
                return body.includes("events_limit_exceeded")
                    ? failed(model, prompt, "Your free monthly allowance of Arkheia checks is used up, so this reply was not requested or checked. It resets next month, or see https://arkheia.ai for more.", "not_checked_monthly_limit_reached")
                    : failed(model, prompt, "The Arkheia hosted service is rate limiting requests right now. Try again shortly.", "not_checked_rate_limited");
            }
            if (resp.status === 401)
                return failed(model, prompt, "The Arkheia service did not accept your Arkheia key. Check ARKHEIA_API_KEY.", "not_checked_arkheia_key_rejected");
            if (resp.status === 400)
                return failed(model, prompt, "The Arkheia service could not use the request. Check that TOGETHER_API_KEY is set and valid for Together, and that the model name is right.", "not_checked_request_rejected");
            return failed(model, prompt, `The Arkheia hosted service returned an error (HTTP ${resp.status}).`, `not_checked_hosted_http_${resp.status}`);
        }
        const data = await resp.json();
        const text = data?.choices?.[0]?.message?.content;
        if (typeof text !== "string") {
            return failed(model, prompt, "The reply from the Arkheia service was not in the expected format.", "not_checked_bad_reply_format");
        }
        const base = {
            response: text, model, prompt_hash: crypto.createHash('sha256').update(prompt).digest('hex'),
            usage: data.usage || {}, error: null,
        };
        const block = data?.arkheia;
        const wellFormed = block !== null && typeof block === "object" && !Array.isArray(block);
        let arkheia;
        if (!wellFormed) {
            const why = mode === "code" ? "not_checked_no_verdict_returned" : "not_checked_mode_code_needed";
            arkheia = { ...(0, assessment_js_1.notAssessed)(mode === "code" ? "unknown" : "screening_disabled"), error: why };
        }
        else if ((0, assessment_js_1.finishFromOpenAICompatible)(data) !== "complete") {
            arkheia = { ...(0, assessment_js_1.notAssessed)("incomplete_response"), error: "not_checked_reply_did_not_finish_normally" };
        }
        else {
            arkheia = (0, assessment_js_1.applyAssessment)({ ...(0, assessment_js_1.safeMeta)(block), source: "hosted" }, (0, assessment_js_1.assessmentFromDetector)(block, "risk", model));
        }
        // No public surface carries a confidence number; the hosted proxy sends none.
        delete arkheia.confidence;
        return { ...base, arkheia: (0, feedback_js_1.withReportability)(arkheia) };
    }
    catch (e) {
        clearTimeout(timeoutId);
        const err = e?.name === 'AbortError' ? "timeout" : (0, egress_js_1.describeTransportError)(e).text;
        return failed(model, prompt, err, "not_checked_hosted_unreachable");
    }
}
