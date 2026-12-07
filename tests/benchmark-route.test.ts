import { beforeEach, describe, expect, it, vi } from "vitest";
import { runRedTeamBenchmark } from "@/lib/benchmark/runner";
import { POST } from "@/app/api/benchmark/route";

vi.mock("@/lib/benchmark/runner", () => ({
  runRedTeamBenchmark: vi.fn(),
}));

const mockedRunRedTeamBenchmark = vi.mocked(runRedTeamBenchmark);

function createRequest(body: string, clientIp: string): Request {
  return new Request("http://localhost/api/benchmark", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-forwarded-for": clientIp,
    },
    body,
  });
}

describe("POST /api/benchmark", () => {
  beforeEach(() => {
    mockedRunRedTeamBenchmark.mockReset();
  });

  it("rejects malformed JSON without starting a benchmark", async () => {
    const response = await POST(createRequest("{", "192.0.2.10"));

    expect(response.status).toBe(400);
    expect(mockedRunRedTeamBenchmark).not.toHaveBeenCalled();
  });

  it("rejects an empty object instead of starting the default benchmark", async () => {
    const response = await POST(createRequest("{}", "192.0.2.11"));

    expect(response.status).toBe(400);
    expect(mockedRunRedTeamBenchmark).not.toHaveBeenCalled();
  });
});
