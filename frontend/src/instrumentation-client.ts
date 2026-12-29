import { initTelemetry } from "@/lib/telemetry";

try {
  initTelemetry();
} catch {
  // Telemetry initialization must never block client hydration.
}
