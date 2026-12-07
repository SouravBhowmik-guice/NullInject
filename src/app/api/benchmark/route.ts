import { NextResponse } from "next/server";
import { runRedTeamBenchmark } from "@/lib/benchmark/runner";
import { LIMITS } from "@/lib/config";
import { apiRateLimiter, getClientIp } from "@/lib/rate-limit";
import {
  benchmarkRequestSchema,
  formatValidationError,
} from "@/lib/validation";

export async function POST(request: Request): Promise<Response> {
  const clientIp = getClientIp(request.headers);
  const rateCheck = apiRateLimiter.check(
    `benchmark:${clientIp}`,
    LIMITS.RATE_LIMIT_BENCHMARK_MAX
  );

  if (!rateCheck.allowed) {
    return NextResponse.json(
      {
        error:
          "Benchmark rate limit exceeded. Please wait before running another suite.",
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

  const parsed = benchmarkRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error: "Validation failed.",
        details: formatValidationError(parsed.error),
      },
      { status: 400 }
    );
  }

  const benchmarkResult = await runRedTeamBenchmark({
    mode: parsed.data.mode,
    suiteMode: parsed.data.suiteMode,
    includeBaseline: parsed.data.includeBaseline,
  });

  return NextResponse.json(benchmarkResult, {
    status: 200,
    headers: {
      "X-RateLimit-Remaining": String(rateCheck.remaining),
    },
  });
}
