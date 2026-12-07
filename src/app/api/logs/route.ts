import { connection, NextResponse } from "next/server";
import { LIMITS } from "@/lib/config";
import { getRecentThreatLogs } from "@/lib/google/firestore";
import { isGeminiConfigured } from "@/lib/google/genai";
import { apiRateLimiter, getClientIp } from "@/lib/rate-limit";

export async function GET(request: Request): Promise<Response> {
  await connection();

  const clientIp = getClientIp(request.headers);
  const rateCheck = apiRateLimiter.check(
    `logs:${clientIp}`,
    LIMITS.RATE_LIMIT_LOGS_MAX
  );

  if (!rateCheck.allowed) {
    return NextResponse.json(
      {
        error: "Rate limit exceeded.",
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

  const result = await getRecentThreatLogs();
  return NextResponse.json(
    {
      ...result,
      geminiConfigured: isGeminiConfigured(),
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "private, no-store",
      },
    }
  );
}
