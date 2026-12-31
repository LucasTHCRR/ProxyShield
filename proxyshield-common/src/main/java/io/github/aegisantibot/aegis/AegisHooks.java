package io.github.aegisantibot.aegis;

import java.util.logging.Level;

import com.github.retrooper.packetevents.protocol.player.User;

// alles, was je nach Plugin anders ist
public interface AegisHooks {
	// null = Verbindung nicht pruefen (z.B. Geyser)
	String resolveIp(User user);

	boolean isKnown(String ip);

	String rejectedMessage();

	String blockedMessage(String time);

	default String verifyMessage() {
		return "Bot attack detected. Please reconnect to join.";
	}

	default String captchaMessage() {
		return "Type the code from the map in chat.";
	}

	default String captchaSolvedMessage() {
		return "Thanks, have fun!";
	}

	void log(Level level, String message);

	default void error(String where, Throwable error) {
		this.log(Level.WARNING, "[AEGIS] Error in " + where + ": " + error);
	}
}
