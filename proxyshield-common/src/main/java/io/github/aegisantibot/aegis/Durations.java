package io.github.aegisantibot.aegis;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Durations {
	private static final Pattern PART = Pattern.compile("(\\d+)\\s*(ms|s|m|h|d)", Pattern.CASE_INSENSITIVE);

	private Durations() {}

	public static long parse(String text, long fallback) {
		if (text == null) { return fallback; }
		String trimmed = text.trim();
		if (trimmed.isEmpty()) { return fallback; }
		if (trimmed.chars().allMatch(Character::isDigit)) {
			try {
				return Long.parseLong(trimmed) * 1000L;
			} catch (NumberFormatException ex) { return fallback; }
		}
		
		Matcher matcher = PART.matcher(trimmed);
		long total = 0L;
		int end = 0;
		while (matcher.find()) {
			if (matcher.start() != end && !trimmed.substring(end, matcher.start()).isBlank()) { return fallback; }
			end = matcher.end();
			long value;
			try {
				value = Long.parseLong(matcher.group(1));
			} catch (NumberFormatException ex) { return fallback; }
			total += switch (matcher.group(2).toLowerCase()) {
				case "ms" -> value;
				case "s" -> value * 1000L;
				case "m" -> value * 60_000L;
				case "h" -> value * 3_600_000L;
				default -> value * 86_400_000L;
			};
		}
		if (end == 0 || !trimmed.substring(end).isBlank()) { return fallback; }
		return total;
	}

	public static String format(long millis) {
		long seconds = Math.max(1L, (millis + 999L) / 1000L);
		long days = seconds / 86400L;
		long hours = (seconds % 86400L) / 3600L;
		long minutes = (seconds % 3600L) / 60L;
		long secs = seconds % 60L;
		
		StringBuilder builder = new StringBuilder(16);
		if (days > 0) { builder.append(days).append("d "); }
		if (hours > 0) { builder.append(hours).append("h "); }
		if (minutes > 0) { builder.append(minutes).append("m "); }
		if (secs > 0 || builder.length() == 0) { builder.append(secs).append('s'); }
		return builder.toString().trim();
	}
}
