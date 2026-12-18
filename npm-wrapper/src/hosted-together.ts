import * as crypto from 'crypto';
import { assessmentFromDetector, applyAssessment, finishFromOpenAICompatible, notAssessed, safeMeta } from './assessment.js';
import { describeTransportError, isSecureHostedUrl } from './egress.js';
import { modelNameError } from './providers.js';
import { withReportability } from './feedback.js';

/**
 * Together models that are checked by sending the request THROUGH the hosted Arkheia service (an
 * OpenAI-compatible chat completions route), because the check reads figures in the provider's own
 * response that a text-only verify never sees. Every other model goes direct to Together.
 */
export const HOSTED_TOGETHER_MODELS: readonly string[] = ["deepseek-ai/DeepSeek-V4.1-Flash-1214"];

const TIMEOUT_MS = 60 * 1000;

export function isHostedTogetherModel(model: string): boolean {
    return HOSTED_TOGETHER_MODELS.includes(model);
}

function endpoint(hostedUrl: string): string {
    const base = hostedUrl.replace(/\/+$/, "");
    return base.endsWith("/v1") ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
}

function failed(model: string, prompt: string, error: string, note: string) {
    return {
        response: "", model, prompt_hash: crypto.createHash('sha256').update(prompt).digest('hex'), error,
        arkheia: withReportability({ ...notAssessed("provider_error"), error: note }),
    };
}

/**
 * Call a hosted-route Together model through the Arkheia hosted service and build the tool result from
 * the `arkheia` block it returns. Neither key is ever logged or returned. A missing, malformed or
 * unassessed block is reported as not checked, never as LOW.
 */
export async function run_together_hosted(
    prompt: string,
    model: string,
    mode: "code" | undefined,
    hostedUrl: string,
    arkheiaKey: string | undefined,
    maxTokens: number = 2048,
): Promise<Record<string, any>> {
    if (modelNameError(model, false)) return failed("", prompt, "invalid_model_name", "not_checked_invalid_model_name");
    const togetherKey = process.env.TOGETHER_API_KEY;
    if (!togetherKey) return failed(model, prompt, "TOGETHER_API_KEY not set", "not_checked_no_together_key");
    if (!arkheiaKey) {
        return failed(model, prompt, "ARKHEIA_API_KEY not set: this model is checked through the Arkheia hosted service, which needs your Arkheia key (free at https://app.arkheia.ai/signup).", "not_checked_no_arkheia_key");
    }
    if (!isSecureHostedUrl(hostedUrl)) {
        return failed(model, prompt, "The configured Arkheia URL is not https, so neither key was sent.", "not_checked_insecure_hosted_url");
    }

    const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "x-arkheia-key": arkheiaKey,
        "X-Together-Key": togetherKey,
    };
    if (mode === "code") headers["X-Arkheia-Mode"] = "code";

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
                try { body = await resp.text(); } catch { /* unreadable body: use the generic message */ }
                return body.includes("events_limit_exceeded")
                    ? failed(model, prompt, "Your free monthly allowance of Arkheia checks is used up, so this reply was not requested or checked. It resets next month, or see https://arkheia.ai for more.", "not_checked_monthly_limit_reached")
                    : failed(model, prompt, "The Arkheia hosted service is rate limiting requests right now. Try again shortly.", "not_checked_rate_limited");
            }
            if (resp.status === 401) return failed(model, prompt, "The Arkheia service did not accept your Arkheia key. Check ARKHEIA_API_KEY.", "not_checked_arkheia_key_rejected");
            if (resp.status === 400) return failed(model, prompt, "The Arkheia service could not use the request. Check that TOGETHER_API_KEY is set and valid for Together, and that the model name is right.", "not_checked_request_rejected");
            return failed(model, prompt, `The Arkheia hosted service returned an error (HTTP ${resp.status}).`, `not_checked_hosted_http_${resp.status}`);
        }

        const data: any = await resp.json();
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
        let arkheia: Record<string, any>;
        if (!wellFormed) {
            const why = mode === "code" ? "not_checked_no_verdict_returned" : "not_checked_mode_code_needed";
            arkheia = { ...notAssessed(mode === "code" ? "unknown" : "screening_disabled"), error: why };
        } else if (finishFromOpenAICompatible(data) !== "complete") {
            arkheia = { ...notAssessed("incomplete_response"), error: "not_checked_reply_did_not_finish_normally" };
        } else {
            arkheia = applyAssessment({ ...safeMeta(block), source: "hosted" }, assessmentFromDetector(block, "risk", model));
        }
        // No public surface carries a confidence number; the hosted proxy sends none.
        delete (arkheia as any).confidence;
        return { ...base, arkheia: withReportability(arkheia) };
    } catch (e: any) {
        clearTimeout(timeoutId);
        const err = e?.name === 'AbortError' ? "timeout" : describeTransportError(e).text;
        return failed(model, prompt, err, "not_checked_hosted_unreachable");
    }
}
