package io.github.aegisantibot.aegis;

import java.util.Random;

// dunkle, mehrfarbige Ziffern mit Stoerboegen gleicher Farbe und Dicke: Farbfilter und Schwellwert trennen sie nicht sauber
public final class CaptchaImage {
	public static final int SIZE = 128;

	// Kartenfarben: Basis * 4 + Helligkeit
	private static final byte[] LIGHT = {c(8, 2), c(3, 2), c(2, 2), c(5, 2), c(14, 2), c(22, 2)};
	private static final byte[] DARK = {c(29, 2), c(25, 0), c(28, 3), c(26, 3), c(27, 3), c(24, 3), c(21, 3)};

	// 5x7-Ziffern, je Zeile 5 Bit
	private static final int[][] DIGITS = {
		{14, 17, 19, 21, 25, 17, 14},
		{4, 12, 4, 4, 4, 4, 14},
		{14, 17, 1, 2, 4, 8, 31},
		{30, 1, 1, 14, 1, 1, 30},
		{2, 6, 10, 18, 31, 2, 2},
		{31, 16, 30, 1, 1, 17, 14},
		{6, 8, 16, 30, 17, 17, 14},
		{31, 1, 2, 4, 8, 8, 8},
		{14, 17, 17, 14, 17, 17, 14},
		{14, 17, 17, 15, 1, 2, 12}
	};

	private CaptchaImage() {}

	private static byte c(int base, int shade) {
		return (byte) (base * 4 + shade);
	}

	public static byte[] render(String code, Random random) {
		byte[] ink = new byte[SIZE * SIZE];
		byte last = 0;
		// zwei kleine Koeder-Ziffern zwischen den grossen: Menschen lesen nur die grossen, OCR liest alle mit
		int skip = random.nextInt(Math.max(1, code.length() - 1));
		int x = 2 + random.nextInt(4);
		for (int i = 0; i < code.length(); i++) {
			int digit = code.charAt(i) - '0';
			if (digit < 0 || digit > 9) { continue; }
			last = dark(random, last);
			glyph(ink, DIGITS[digit], x, 46 + random.nextInt(13) - 6, 4.4, Math.toRadians(random.nextInt(25) - 12), last);
			x += 24;
			if (i < code.length() - 1 && i != skip) {
				last = dark(random, last);
				glyph(ink, DIGITS[random.nextInt(10)], x, 54 + random.nextInt(19) - 9, 2.3, Math.toRadians(random.nextInt(31) - 15), last);
				x += 13;
			}
		}
		// Stoerboegen in Strichdicke, quer durch die Ziffern
		for (int i = 0, n = 2 + random.nextInt(2); i < n; i++) {
			arc(ink, random, dark(random, (byte) 0));
		}

		byte[] pixels = new byte[SIZE * SIZE];
		java.util.Arrays.fill(pixels, LIGHT[random.nextInt(LIGHT.length)]);
		for (int i = 0; i < 45; i++) {
			disc(pixels, null, random.nextInt(SIZE), random.nextInt(SIZE), 3 + random.nextInt(8), LIGHT[random.nextInt(LIGHT.length)]);
		}
		for (int i = 0; i < pixels.length; i++) {
			if (ink[i] != 0) { pixels[i] = ink[i]; }
		}
		// kleine Luecken in den Strichen
		for (int i = 0; i < 5; i++) {
			disc(pixels, ink, 10 + random.nextInt(SIZE - 20), 34 + random.nextInt(SIZE - 68), 1, LIGHT[random.nextInt(LIGHT.length)]);
		}
		return pixels;
	}

	private static byte dark(Random random, byte not) {
		byte color;
		do { color = DARK[random.nextInt(DARK.length)]; } while (color == not);
		return color;
	}

	private static void arc(byte[] ink, Random random, byte color) {
		double cx = random.nextInt(SIZE), cy = random.nextInt(SIZE);
		double radius = 14 + random.nextInt(40);
		double start = random.nextDouble() * Math.PI * 2, length = 0.6 + random.nextDouble() * 1.2;
		for (double a = start; a < start + length; a += 0.4 / radius) {
			int px = (int) Math.round(cx + Math.cos(a) * radius), py = (int) Math.round(cy + Math.sin(a) * radius);
			for (int dy = -2; dy <= 2; dy++) {
				for (int dx = -2; dx <= 2; dx++) {
					int x = px + dx, y = py + dy;
					if (x >= 0 && y >= 0 && x < SIZE && y < SIZE && dx * dx + dy * dy <= 4) { ink[y * SIZE + x] = color; }
				}
			}
		}
	}

	private static void disc(byte[] pixels, byte[] only, int cx, int cy, int radius, byte color) {
		for (int y = cy - radius; y <= cy + radius; y++) {
			for (int x = cx - radius; x <= cx + radius; x++) {
				if (x < 0 || y < 0 || x >= SIZE || y >= SIZE || (x - cx) * (x - cx) + (y - cy) * (y - cy) > radius * radius) { continue; }
				if (only != null && only[y * SIZE + x] == 0) { continue; }
				pixels[y * SIZE + x] = color;
			}
		}
	}

	private static void glyph(byte[] ink, int[] rows, int left, int top, double scale, double angle, byte color) {
		double width = 5 * scale, height = 7 * scale;
		double cx = left + width / 2.0, cy = top + height / 2.0;
		double cos = Math.cos(angle), sin = Math.sin(angle);
		int reach = (int) Math.ceil(Math.hypot(width, height) / 2) + 1;
		for (int y = (int) cy - reach; y <= cy + reach; y++) {
			for (int x = (int) cx - reach; x <= cx + reach; x++) {
				if (x < 0 || y < 0 || x >= SIZE || y >= SIZE) { continue; }
				// zurueckdrehen und in der 5x7-Schrift nachsehen
				double u = (x - cx) * cos + (y - cy) * sin + width / 2.0;
				double v = -(x - cx) * sin + (y - cy) * cos + height / 2.0;
				int col = (int) Math.floor(u / scale), row = (int) Math.floor(v / scale);
				if (col < 0 || col > 4 || row < 0 || row > 6) { continue; }
				if ((rows[row] >> (4 - col) & 1) != 0) { ink[y * SIZE + x] = color; }
			}
		}
	}
}
