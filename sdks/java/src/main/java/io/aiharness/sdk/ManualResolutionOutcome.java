package io.aiharness.sdk;

/**
 * Dual-control resolution outcomes for {@code POST /v1/actions/{action_id}/resolve}.
 */
public enum ManualResolutionOutcome {
    CONFIRMED_APPLIED("confirmed_applied"),
    CONFIRMED_NOT_APPLIED("confirmed_not_applied");

    private final String wireValue;

    ManualResolutionOutcome(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static ManualResolutionOutcome fromWire(String wireValue) {
        if (wireValue == null) {
            throw new HarnessValidationException("Manual resolution outcome must not be null.", "outcome");
        }
        return switch (wireValue) {
            case "confirmed_applied" -> CONFIRMED_APPLIED;
            case "confirmed_not_applied" -> CONFIRMED_NOT_APPLIED;
            default -> throw new HarnessValidationException("Unrecognized manual resolution outcome.", "outcome");
        };
    }

    public static boolean isValid(String wireValue) {
        return "confirmed_applied".equals(wireValue) || "confirmed_not_applied".equals(wireValue);
    }
}
