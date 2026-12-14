import { NextRequest, NextResponse } from "next/server";
import { processLicenseAction } from "@/lib/license";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const result = processLicenseAction((body && typeof body === "object" ? body : {}) as Record<string, unknown>);
    return NextResponse.json(result.body, { status: result.status });
  } catch (err: any) {
    return NextResponse.json(
      { valid: false, error: err?.message || "License processing error" },
      { status: 500 }
    );
  }
}
