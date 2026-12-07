import { NextResponse } from "next/server";
import { LIMITS } from "@/lib/config";
import { runShieldPipeline } from "@/lib/firewall/pipeline";
import { apiRateLimiter, getClientIp } from "@/lib/rate-limit";
import { formatValidationError, shieldRequestSchema } from "@/lib/validation";

export async function POST(request: Request): Promise<Response> {
  const clientIp = getClientIp(request.headers);
  const rateCheck = apiRateLimiter.check(
    `shield:${clientIp}`,
    LIMITS.RATE_LIMIT_SHIELD_MAX
  );

  if (!rateCheck.allowed) {
    return NextResponse.json(
      {
        error: "Rate limit exceeded. Please wait before sending more prompts.",
        retryAfterSec: rateCheck.retryAfterSec,
      },
      {
        status: 429,
        headers: {
          "Retry-After": String(rateCheck.retryAfterSec),
        },
      }
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body." },
      { status: 400 }
    );
  }

  const parsed = shieldRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error: "Validation failed.",
        details: formatValidationError(parsed.error),
      },
      { status: 400 }
    );
  }

  const result = await runShieldPipeline({
    prompt: parsed.data.prompt,
    policy: parsed.data.policy,
    compareUnprotected: parsed.data.compareUnprotected,
  });

  return NextResponse.json(result, {
    status: 200,
    headers: {
      "X-RateLimit-Remaining": String(rateCheck.remaining),
    },
  });
}
