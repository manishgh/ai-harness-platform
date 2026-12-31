package io.aiharness.sdk;

/**
 * Lifecycle states of a governed Release 1 write action proposal.
 */
public enum ActionStatus {
    PENDING("pending"),
    REJECTED("rejected"),
    EXPIRED("expired"),
    QUEUED("queued"),
    SENDING("sending"),
    DONE("done"),
    BLOCKED("blocked"),
    UNKNOWN("unknown"),
    MANUAL("manual"),
    RESOLVED_NOT_APPLIED("resolved_not_applied");

    private final String wireValue;

    ActionStatus(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static ActionStatus fromWire(String wireValue) {
        if (wireValue == null) {
            throw new HarnessValidationException("Action status must not be null.", "status");
        }
        return switch (wireValue) {
            case "pending" -> PENDING;
            case "rejected" -> REJECTED;
            case "expired" -> EXPIRED;
            case "queued" -> QUEUED;
            case "sending" -> SENDING;
            case "done" -> DONE;
            case "blocked" -> BLOCKED;
            case "unknown" -> UNKNOWN;
            case "manual" -> MANUAL;
            case "resolved_not_applied" -> RESOLVED_NOT_APPLIED;
            default -> throw new HarnessValidationException("Unrecognized action status.", "status");
        };
    }

    public static boolean isValid(String wireValue) {
        if (wireValue == null) {
            return false;
        }
        return switch (wireValue) {
            case "pending", "rejected", "expired", "queued", "sending", "done", "blocked", "unknown", "manual", "resolved_not_applied" -> true;
            default -> false;
        };
    }
}
