import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptofs.DirectoryIdBackup;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoader;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;

/**
 * Cryptomator's side of the interoperability test (see interop/run.sh). It
 * uses cryptofs, the vault library inside the Cryptomator apps.
 *
 *   create <vault> <password> <SIV_GCM|SIV_CTRMAC>
 *   import <vault> <password> <srcdir>
 *   dump   <vault> <password>
 *   mutate <vault> <password> <mirror>   same edits on the vault and a plain folder
 *   check-dirids <vault> <password> <SIV_GCM|SIV_CTRMAC>
 *                                        decrypt every dirid.c9r backup and check it
 *                                        names the folder it is in
 */
public class Interop {
	// The Cryptomator desktop app uses an empty pepper.
	private static final byte[] PEPPER = new byte[0];
	private static final SecureRandom RNG = new SecureRandom();

	public static void main(String[] a) throws Exception {
		switch (a[0]) {
			case "create" -> create(Path.of(a[1]), a[2], a[3]);
			case "import" -> {
				try (FileSystem fs = open(Path.of(a[1]), a[2])) {
					copyTree(Path.of(a[3]), fs.getPath("/"));
				}
			}
			case "dump" -> {
				try (FileSystem fs = open(Path.of(a[1]), a[2])) {
					dump(fs.getPath("/"));
				}
			}
			case "check-dirids" -> checkDirIds(Path.of(a[1]), a[2], a[3]);
			case "mutate" -> {
				try (FileSystem fs = open(Path.of(a[1]), a[2])) {
					mutate(fs.getPath("/"));
					mutate(Path.of(a[3]));
				}
			}
			default -> throw new IllegalArgumentException(a[0]);
		}
	}

	static void create(Path vault, String password, String combo) throws Exception {
		Files.createDirectories(vault);
		Masterkey mk = Masterkey.generate(RNG);
		new MasterkeyFileAccess(PEPPER, RNG).persist(mk, vault.resolve("masterkey.cryptomator"), password);
		CryptoFileSystemProperties props = CryptoFileSystemProperties.cryptoFileSystemProperties()
				.withKeyLoader(uri -> mk.copy())
				.withCipherCombo(CryptorProvider.Scheme.valueOf(combo))
				.build();
		CryptoFileSystemProvider.initialize(vault, props, URI.create("masterkeyfile:masterkey.cryptomator"));
		mk.destroy();
	}

	static FileSystem open(Path vault, String password) throws Exception {
		MasterkeyFileAccess mfa = new MasterkeyFileAccess(PEPPER, RNG);
		MasterkeyLoader loader = uri -> mfa.load(vault.resolve(uri.getSchemeSpecificPart()), password);
		return CryptoFileSystemProvider.newFileSystem(vault,
				CryptoFileSystemProperties.cryptoFileSystemProperties().withKeyLoader(loader).build());
	}

	static void copyTree(Path src, Path dstRoot) throws IOException {
		List<Path> all;
		try (Stream<Path> s = Files.walk(src)) {
			all = s.filter(p -> !p.equals(src)).sorted().toList();
		}
		for (Path p : all) {
			Path dst = dstRoot.resolve(src.relativize(p).toString());
			if (Files.isSymbolicLink(p)) {
				Files.createSymbolicLink(dst, dstRoot.getFileSystem().getPath(Files.readSymbolicLink(p).toString()));
			} else if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
				Files.createDirectories(dst);
			} else {
				try (InputStream in = Files.newInputStream(p); OutputStream out = Files.newOutputStream(dst)) {
					in.transferTo(out);
				}
			}
		}
	}

	static void dump(Path root) throws Exception {
		List<Path> all;
		try (Stream<Path> s = Files.walk(root)) {
			all = s.filter(p -> !p.equals(root)).toList();
		}
		for (Path p : all) {
			String rel = root.relativize(p).toString();
			if (Files.isSymbolicLink(p)) {
				System.out.println("l " + rel + " -> " + Files.readSymbolicLink(p));
			} else if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
				System.out.println("d " + rel);
			} else {
				MessageDigest md = MessageDigest.getInstance("SHA-256");
				long n = 0;
				try (InputStream in = Files.newInputStream(p)) {
					byte[] buf = new byte[65536];
					for (int r; (r = in.read(buf)) > 0; n += r) {
						md.update(buf, 0, r);
					}
				}
				long size = Files.size(p);
				if (size != n) {
					throw new IOException(rel + ": size " + size + " but read " + n);
				}
				System.out.println("f " + rel + " " + n + " " + HexFormat.of().formatHex(md.digest()));
			}
		}
	}

	/** Cryptomator's recovery reads dirid.c9r; check every one decrypts and matches its folder. */
	static void checkDirIds(Path vault, String password, String combo) throws Exception {
		Masterkey mk = new MasterkeyFileAccess(PEPPER, RNG).load(vault.resolve("masterkey.cryptomator"), password);
		var cryptor = CryptorProvider.forScheme(CryptorProvider.Scheme.valueOf(combo)).provide(mk, RNG);
		List<Path> dirs;
		try (Stream<Path> s = Files.walk(vault.resolve("d"), 2)) {
			dirs = s.filter(p -> vault.resolve("d").relativize(p).getNameCount() == 2).toList();
		}
		for (Path dir : dirs) {
			String id = new String(DirectoryIdBackup.read(cryptor, dir), StandardCharsets.UTF_8);
			String hash = cryptor.fileNameCryptor().hashDirectoryId(id);
			String expected = dir.getParent().getFileName().toString() + dir.getFileName();
			if (!hash.equals(expected)) {
				throw new IOException(dir + ": dirid.c9r holds \"" + id + "\" which belongs in " + hash);
			}
		}
		System.out.println(dirs.size());
	}

	/** Edits applied by Cryptomator's library to a vault cryptik wrote. */
	static void mutate(Path r) throws IOException {
		String longName = "renamed by cryptomator " + "x".repeat(200) + ".txt";
		Files.move(r.resolve("small"), r.resolve(longName));
		Files.move(r.resolve("made-by-cryptik"), r.resolve("nested").resolve("moved by cryptomator " + "y".repeat(180)));
		try (FileChannel ch = FileChannel.open(r.resolve("big.bin"), StandardOpenOption.WRITE)) {
			ch.write(ByteBuffer.wrap("written by cryptomator".getBytes(StandardCharsets.UTF_8)), 70000);
		}
		try (FileChannel ch = FileChannel.open(r.resolve("chunk-plus-one"), StandardOpenOption.WRITE)) {
			ch.truncate(1000);
		}
		Files.delete(r.resolve("dangling"));
		Files.createDirectories(r.resolve("made-by-cryptomator/sub"));
		Files.writeString(r.resolve("made-by-cryptomator/sub/hello.txt"), "hello from cryptomator\n");
	}
}
