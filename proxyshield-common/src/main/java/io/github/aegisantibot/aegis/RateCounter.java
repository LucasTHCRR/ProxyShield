package io.github.aegisantibot.aegis;

import java.util.concurrent.atomic.AtomicLong;

final class RateCounter {
	private static final int SHIFT = 24;
	private static final long MASK = (1L << SHIFT) - 1L;
	private final AtomicLong state = new AtomicLong();

	long hit(long now) {
		long second = now / 1000L;
		return state.updateAndGet(previous -> {
			if ((previous >>> SHIFT) != second) { return (second << SHIFT) | 1L; }
			return (previous & MASK) == MASK ? previous : previous + 1L;
		}) & MASK;
	}
}
