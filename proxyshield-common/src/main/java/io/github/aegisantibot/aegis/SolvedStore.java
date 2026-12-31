package io.github.aegisantibot.aegis;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

// Spieler, die das Captcha schon geloest haben, in einer lokalen SQL-Datenbank
public final class SolvedStore implements AutoCloseable {
	private final Connection connection;
	private final BiConsumer<String, Throwable> errors;
	private final Set<String> names = ConcurrentHashMap.newKeySet();
	private final Set<String> pairs = ConcurrentHashMap.newKeySet();
	private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
		Thread thread = new Thread(r, "Aegis Captcha Store");
		thread.setDaemon(true);
		return thread;
	});

	public SolvedStore(String url, BiConsumer<String, Throwable> errors) throws SQLException {
		this.errors = errors;
		if (url.startsWith("jdbc:sqlite:")) {
			try { Class.forName("org.sqlite.JDBC"); } catch (ClassNotFoundException ignored) {}
		}
		this.connection = DriverManager.getConnection(url);
		try (Statement statement = connection.createStatement()) {
			statement.executeUpdate("CREATE TABLE IF NOT EXISTS aegis_captcha (name VARCHAR(16) NOT NULL, ip VARCHAR(45) NOT NULL, solved BIGINT NOT NULL, PRIMARY KEY (name, ip))");
			try (ResultSet rows = statement.executeQuery("SELECT name, ip FROM aegis_captcha")) {
				while (rows.next()) { this.remember(rows.getString(1), rows.getString(2)); }
			}
		} catch (SQLException ex) {
			connection.close();
			throw ex;
		}
	}

	// ohne Mojang-Login zaehlt der Name nur zusammen mit derselben IP
	public boolean has(String nick, String ip, boolean authenticated) {
		if (nick == null) { return false; }
		String name = nick.toLowerCase(Locale.ROOT);
		return authenticated ? names.contains(name) : ip != null && pairs.contains(name + '|' + ip);
	}

	public void add(String nick, String ip) {
		if (nick == null || ip == null || !this.remember(nick, ip)) { return; }
		String name = nick.toLowerCase(Locale.ROOT);
		long now = System.currentTimeMillis();
		writer.execute(() -> {
			try (PreparedStatement insert = connection.prepareStatement("INSERT INTO aegis_captcha (name, ip, solved) VALUES (?, ?, ?)")) {
				insert.setString(1, name);
				insert.setString(2, ip);
				insert.setLong(3, now);
				insert.executeUpdate();
			} catch (SQLException ex) {
				errors.accept("SolvedStore.add", ex);
			}
		});
	}

	public int size() {
		return pairs.size();
	}

	private boolean remember(String nick, String ip) {
		String name = nick.toLowerCase(Locale.ROOT);
		names.add(name);
		return pairs.add(name + '|' + ip);
	}

	@Override
	public void close() {
		writer.shutdown();
		try {
			writer.awaitTermination(5L, TimeUnit.SECONDS);
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
		try {
			connection.close();
		} catch (SQLException ex) {
			errors.accept("SolvedStore.close", ex);
		}
	}
}
