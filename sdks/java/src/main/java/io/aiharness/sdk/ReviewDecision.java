package io.aiharness.sdk;

/**
 * Approved reviewer decisions for {@code POST /v1/actions/{action_id}/reviews}.
 */
public enum ReviewDecision {
    APPROVE("approve"),
    REJECT("reject");

    private final String wireValue;

    ReviewDecision(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static ReviewDecision fromWire(String wireValue) {
        if (wireValue == null) {
            throw new HarnessValidationException("Review decision must not be null.", "decision");
        }
        return switch (wireValue) {
            case "approve" -> APPROVE;
            case "reject" -> REJECT;
            default -> throw new HarnessValidationException("decision must be 'approve' or 'reject'.", "decision");
        };
    }

    public static boolean isValid(String wireValue) {
        return "approve".equals(wireValue) || "reject".equals(wireValue);
    }
}
