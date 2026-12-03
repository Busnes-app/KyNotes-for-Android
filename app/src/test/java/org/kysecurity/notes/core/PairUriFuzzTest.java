package org.kysecurity.notes.core;

import com.code_intelligence.jazzer.junit.FuzzTest;

public class PairUriFuzzTest {
    @FuzzTest(maxDuration = "20s")
    public void parse(String input) {
        if (input == null) {
            return;
        }
        PairUri parsed = PairUri.Companion.parse(input, false);
        if (parsed != null) {
            if (!parsed.getOrigin().startsWith("https://")) {
                throw new AssertionError("Non-HTTPS origin accepted: " + parsed.getOrigin());
            }
            if (parsed.getPin() != null && !TlsPins.INSTANCE.valid(parsed.getPin())) {
                throw new AssertionError("Invalid pin accepted: " + parsed.getPin());
            }
        }
    }
}
