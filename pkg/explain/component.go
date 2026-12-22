package explain

import "strings"

// What a piece of software does decides how an attacker gets at it and why a
// flaw in it matters. A flaw in a library that reads images is set off by
// getting the application to open an image. The same flaw in a login
// component is set off by trying to log in. A reader who does not know what
// "krb5-libs" is cannot judge either until someone says what it is for.
//
// This is general knowledge about software, not about any one flaw. It is
// what lets the report say something useful when a CVE record says little.

// role is a broad job a piece of software does.
type role struct {
	// Reach is how data from an attacker gets to software in this role.
	Reach string
	// Care is why flaws in software like this matter.
	Care string
	// Typical is what flaws in software like this usually lead to. It is
	// what the report falls back on when a flaw has not been rated.
	Typical string
}

var roles = map[string]role{
	"crypto": {
		"It handles encrypted connections and certificates, so it reads data sent by strangers before anyone has logged in. An attacker reaches it by connecting to a service that uses it, or by getting the application to connect to a server they control.",
		"Almost everything that talks over a network depends on it. A flaw here can expose traffic that was believed to be private, or take down services that everything else relies on.",
		"Flaws in software like this most often expose traffic that was meant to be private, let a false identity be accepted as genuine, or crash the service.",
	},
	"parser": {
		"It reads files or documents, and those often come from outside: an upload, an attachment, a download, a message from another system. An attacker reaches it by getting the application to open something they prepared.",
		"Software that reads complicated file formats is where a large share of serious flaws are found, because every unusual input is a chance to confuse it. If the application ever opens files from people it does not fully trust, this is a real way in.",
		"Flaws in software like this most often crash the program that opened the file. The serious ones let whoever made the file run their own code inside that program.",
	},
	"archive": {
		"It packs and unpacks compressed files and archives. An attacker reaches it by getting the application, a build, or a person to unpack something they prepared.",
		"Unpacking is often automatic: uploads, backups, software updates and build steps all do it. A prepared archive can crash the program, fill the disk, or write files where they should not go.",
		"Flaws in software like this most often crash the program, fill the disk, or write files outside the folder being unpacked to.",
	},
	"client": {
		"It makes connections to other servers on the application's behalf. An attacker reaches it through whatever it talks to: a server they control, a legitimate server they have compromised, a link the application is told to follow, or a position on the network in between.",
		"Applications trust what comes back from the servers they call. A flaw here means a hostile or compromised server can attack the application that contacted it, or that credentials meant for one server are sent to another.",
		"Flaws in software like this most often send credentials to the wrong server, or let a hostile server crash or take over the program that contacted it.",
	},
	"core": {
		"Nearly every program on the system uses it, so there is no single way in. An attacker reaches it through any program that passes outside data to the affected part of it.",
		"Because it sits underneath everything, a flaw here can be reachable through many different programs. Whether it is reachable in practice depends on which of its features the application actually uses, which is why some flaws here are urgent and others are only theoretical.",
		"Flaws in software like this range from a crash to control of any program that uses the affected feature.",
	},
	"auth": {
		"It decides who gets in and with what rights. An attacker reaches it by trying to log in, or, once on the system with limited access, by using it to try to gain more.",
		"It is the lock on the door. A flaw here can let someone in without valid credentials, or let someone with a little access take a lot.",
		"Flaws in software like this most often let someone in who should not be, or give an account more rights than intended.",
	},
	"tool": {
		"It is a command-line tool. In a container it normally runs only when a script or a person runs it, so an attacker reaches it either after they are already inside, or when the application feeds it files or text from outside.",
		"Flaws in tools like this matter most as a second step: once an attacker is in, every tool in the image is something they can use or abuse. If the application does not need the tool, removing it from the image removes the flaw and takes a tool away from an intruder.",
		"Flaws in software like this most often let a prepared file or input crash the tool, or run commands with the rights of whoever ran it.",
	},
	"library": {
		"It is a library the application's own code is built with. An attacker reaches it through the application, by sending input that the application hands to the affected part of the library.",
		"Applications are mostly made of libraries like this, and a flaw in one is a flaw in every application that uses the affected part of it. Whether yours does is what decides how much this matters.",
		"Flaws in libraries like this range from a crash to control of the application that uses them.",
	},
	"runtime": {
		"It is the engine that runs the application's own code. An attacker reaches it through the application: by sending input that the application passes to the affected feature.",
		"A flaw in the engine can affect every application built on it, but only where the application uses the affected feature with data from outside. Knowing whether yours does is what decides how much this matters.",
		"Flaws in software like this most often crash the application and, at worst, run an attacker's code inside it.",
	},
	"package": {
		"It installs and updates software. It normally runs when an image is built or updated, not while the application is serving users, so an attacker reaches it by tampering with what is being installed or where it is installed from.",
		"Whatever it installs becomes part of the system and is trusted from then on. A flaw here is a risk to the build and update process, which is why where software comes from and how it is verified matters so much.",
		"Flaws in software like this most often let something other than the intended software be installed.",
	},
	"server": {
		"It listens for connections from other machines. An attacker reaches it directly, by connecting and sending requests.",
		"It is the part of the system that strangers talk to first. A flaw here is exposed to anyone who can connect, which on the internet means everyone.",
		"Flaws in software like this most often crash the server, expose what it serves, or give control of it.",
	},
	"data": {
		"It stores and looks up the application's data. An attacker reaches it through the application, by getting crafted queries or crafted data files to it.",
		"It holds what the application knows. A flaw here puts that data at risk of being read, changed or lost.",
		"Flaws in software like this most often expose, change or destroy stored data.",
	},
	"ai": {
		"It loads AI models and the data fed to them. An attacker reaches it through a model file, a dataset, or a prompt or input sent to a model that is being served.",
		"Model files are not just numbers: several common formats can carry code that runs when the model is loaded. Where your models come from, and what inputs your serving endpoints accept, are the questions that decide how much a flaw here matters.",
		"Flaws in software like this most often run code when a model or data file is loaded, or leak data from the serving process.",
	},
	"web": {
		"It is the framework the web application is built on, so it handles every request users send. An attacker reaches it by sending requests to the application.",
		"It sits between the internet and the application's own code. A flaw here can affect every page and every user of the application.",
		"Flaws in software like this most often expose users' data or let requests bypass the application's checks.",
	},
	"service": {
		"It is a background service that manages the system. In a container it is often present but not running. An attacker reaches it only where it is actually running, and usually only from inside the system.",
		"Where it runs, it does so with high rights, so a flaw can turn limited access into full control. In many container images it never runs at all, which is worth confirming.",
		"Flaws in software like this most often give a user who is already on the system more rights than they should have.",
	},
	"trust": {
		"It is the list of authorities the system trusts to vouch for the identity of websites and services. An attacker benefits when an authority on the list should no longer be trusted.",
		"Every encrypted connection the system makes relies on this list. An entry that should not be there means the system may accept a false identity as genuine.",
		"Flaws in software like this most often let an impostor be accepted as a genuine website or service.",
	},
}

// components says what common software is and what role it plays.
var components = []struct {
	match []string
	what  string
	role  string
}{
	{[]string{"openssl", "libssl", "libcrypto"}, "OpenSSL, the library most software uses to encrypt network connections", "crypto"},
	{[]string{"gnutls", "libgnutls"}, "GnuTLS, a library used to encrypt network connections", "crypto"},
	{[]string{"nss", "libnss3"}, "NSS, a library used to encrypt network connections", "crypto"},
	{[]string{"gnupg", "gpg", "gpgv", "libgcrypt", "libgpg-error"}, "GnuPG, used to encrypt data and check digital signatures", "crypto"},
	{[]string{"cryptography"}, "a Python library for encryption", "crypto"},
	{[]string{"ca-certificates"}, "the list of authorities the system trusts to vouch for websites", "trust"},
	{[]string{"curl", "libcurl"}, "curl, a tool and library that programs use to fetch data from other servers", "client"},
	{[]string{"wget"}, "wget, a tool for downloading files", "client"},
	{[]string{"urllib3", "requests", "httpx", "aiohttp"}, "a Python library that applications use to call other services over the web", "client"},
	{[]string{"nghttp2", "libnghttp2"}, "nghttp2, a library that speaks HTTP/2, the protocol behind most web traffic", "client"},
	{[]string{"protobuf", "grpc", "grpcio"}, "a library applications use to exchange data with each other", "client"},
	{[]string{"openldap", "libldap"}, "OpenLDAP, used to look up users and groups in a company directory", "client"},
	{[]string{"glibc", "libc6", "libc-bin", "musl", "libc-utils"}, "the C library, the foundation that nearly every program on the system is built on", "core"},
	{[]string{"libgcc", "libstdc++", "libgomp", "gcc", "libatomic", "libquadmath"}, "the compiler's support libraries, which most compiled programs need to run", "core"},
	{[]string{"glib2", "libglib", "json-glib"}, "GLib, a general-purpose library many programs build on", "core"},
	{[]string{"ncurses", "libtinfo", "libncurses"}, "ncurses, a library for text-based screens in a terminal", "core"},
	{[]string{"pcre", "libpcre", "pcre2"}, "PCRE, a library that matches text patterns", "parser"},
	{[]string{"libxml2"}, "libxml2, a library that reads XML documents", "parser"},
	{[]string{"expat", "libexpat"}, "Expat, a library that reads XML documents", "parser"},
	{[]string{"libxslt"}, "libxslt, a library that transforms XML documents", "parser"},
	{[]string{"pyyaml", "yaml", "libyaml"}, "a library that reads YAML configuration files", "parser"},
	{[]string{"libtiff", "libpng", "libjpeg", "libwebp", "giflib", "openjpeg"}, "a library that reads image files", "parser"},
	{[]string{"pillow"}, "Pillow, a Python library for reading and editing images", "parser"},
	{[]string{"freetype"}, "FreeType, a library that draws fonts", "parser"},
	{[]string{"jinja2"}, "Jinja, a library that builds web pages from templates", "web"},
	{[]string{"zlib", "libz"}, "zlib, a compression library built into a great deal of software", "archive"},
	{[]string{"xz", "liblzma"}, "xz, a compression library and tool", "archive"},
	{[]string{"bzip2", "libbz2"}, "bzip2, a compression library and tool", "archive"},
	{[]string{"gzip"}, "gzip, a file compression tool", "archive"},
	{[]string{"zstd", "libzstd"}, "Zstandard, a compression library and tool", "archive"},
	{[]string{"lz4", "liblz4"}, "LZ4, a compression library", "archive"},
	{[]string{"tar"}, "tar, the tool that packs and unpacks file archives", "archive"},
	{[]string{"cpio"}, "cpio, a tool that packs and unpacks file archives", "archive"},
	{[]string{"unzip", "zip"}, "the tools that pack and unpack zip files", "archive"},
	{[]string{"libarchive"}, "libarchive, a library that reads and writes archive files such as zip and tar", "archive"},
	{[]string{"sqlite", "libsqlite"}, "SQLite, a small database engine embedded in many applications", "data"},
	{[]string{"python", "libpython"}, "Python, a programming language and the software that runs it", "runtime"},
	{[]string{"perl"}, "Perl, a programming language and the software that runs it", "runtime"},
	{[]string{"nodejs"}, "Node.js, the software that runs JavaScript on servers", "runtime"},
	{[]string{"openjdk", "library"}, "Java, a programming language and the software that runs it", "runtime"},
	{[]string{"ruby", "libruby"}, "Ruby, a programming language and the software that runs it", "runtime"},
	{[]string{"golang", "stdlib"}, "Go's standard library, the building blocks every Go program includes", "runtime"},
	{[]string{"krb5", "libkrb5", "libgssapi", "libk5crypto"}, "Kerberos, the system used to prove identities when logging in over a network", "auth"},
	{[]string{"pam", "libpam"}, "PAM, the system component that handles logins", "auth"},
	{[]string{"openssh", "libssh"}, "SSH, the software used for secure remote login", "auth"},
	{[]string{"sudo"}, "sudo, the tool that lets permitted users run commands as the administrator", "auth"},
	{[]string{"shadow", "passwd", "login"}, "the tools that manage user accounts and passwords", "auth"},
	{[]string{"polkit"}, "polkit, which decides whether a program may perform an administrator action", "auth"},
	{[]string{"systemd", "libsystemd", "libudev"}, "systemd, which starts and supervises services on the system", "service"},
	{[]string{"dbus", "libdbus"}, "D-Bus, which lets programs on the system talk to each other", "service"},
	{[]string{"util-linux", "libmount", "libblkid", "libuuid", "libsmartcols", "libfdisk", "mount", "bsdutils"}, "util-linux, a set of basic system tools for disks and processes", "tool"},
	{[]string{"bash", "dash"}, "the command shell used to run commands and scripts", "tool"},
	{[]string{"busybox"}, "BusyBox, a single program that provides the basic command-line tools in small images", "tool"},
	{[]string{"coreutils"}, "the basic command-line tools every Linux system includes", "tool"},
	{[]string{"vim"}, "Vim, a text editor", "tool"},
	{[]string{"gawk", "mawk", "sed", "grep", "findutils", "diffutils", "less"}, "a basic text-processing tool used by scripts and people at the command line", "tool"},
	{[]string{"binutils", "gdb"}, "developer tools for building and inspecting programs", "tool"},
	{[]string{"git"}, "Git, the version control tool", "tool"},
	{[]string{"apk-tools", "rpm", "dnf", "yum", "apt", "dpkg", "libdnf", "librepo", "libsolv", "microdnf"}, "the package manager, which installs and updates software", "package"},
	{[]string{"pip", "setuptools", "wheel"}, "a Python tool for installing software packages", "package"},
	{[]string{"nginx"}, "nginx, a web server", "server"},
	{[]string{"httpd", "apache2"}, "the Apache web server", "server"},
	{[]string{"flask", "django", "fastapi", "starlette", "werkzeug", "tornado"}, "a Python web framework that applications are built on", "web"},
	{[]string{"numpy"}, "NumPy, a Python library for numerical work, used by most data and AI software", "ai"},
	{[]string{"log4j"}, "Log4j, the logging library most Java applications use to write their log files", "library"},
	{[]string{"logback", "slf4j"}, "a logging library used by Java applications", "library"},
	{[]string{"spring-boot"}, "Spring Boot, the framework a great many Java services are built on", "library"},
	{[]string{"spring-security"}, "Spring Security, which handles logins and permissions in Java applications", "auth"},
	{[]string{"spring-web", "spring-webmvc", "spring-webflux"}, "Spring's web layer, which receives and answers web requests in Java applications", "web"},
	{[]string{"spring"}, "the Spring Framework, which Java applications are built on", "library"},
	{[]string{"tomcat"}, "Apache Tomcat, the web server built into or underneath many Java applications", "server"},
	{[]string{"jetty", "undertow"}, "a web server built into Java applications", "server"},
	{[]string{"netty", "reactor-netty"}, "Netty, the networking library Java services use to talk over the network", "server"},
	{[]string{"jackson"}, "Jackson, the library Java applications use to read and write JSON and similar data", "parser"},
	{[]string{"snakeyaml"}, "SnakeYAML, which reads YAML configuration and data in Java applications", "parser"},
	{[]string{"xstream", "gson", "fastjson", "json-smart", "woodstox", "dom4j", "xercesimpl", "xalan"}, "a library Java applications use to read structured data such as JSON or XML", "parser"},
	{[]string{"commons-collections", "commons-beanutils", "commons-text", "commons-lang", "commons-io", "commons-compress", "commons-fileupload", "commons-codec", "guava"}, "a general-purpose Java library that many others are built on", "library"},
	{[]string{"hibernate", "mybatis", "h2", "postgresql", "mysql-connector", "mariadb-java-client", "ojdbc", "mssql-jdbc"}, "a library Java applications use to talk to a database", "data"},
	{[]string{"struts"}, "Apache Struts, a framework for building Java web applications", "web"},
	{[]string{"bcprov", "bcpkix", "nimbus-jose-jwt", "jjwt", "java-jwt"}, "a Java library for encryption, signatures or login tokens", "crypto"},
	{[]string{"kafka", "activemq", "rabbitmq", "amqp-client"}, "a messaging library Java services use to pass work to each other", "service"},
	{[]string{"groovy", "kotlin", "scala"}, "the runtime library of a language that runs on Java", "runtime"},
	{[]string{"langchain4j", "spring-ai", "djl", "deeplearning4j", "onnxruntime"}, "a Java library for calling or running AI models", "ai"},
	{[]string{"torch", "pytorch"}, "PyTorch, a framework for building and running AI models", "ai"},
	{[]string{"tensorflow", "keras"}, "TensorFlow, a framework for building and running AI models", "ai"},
	{[]string{"transformers", "tokenizers", "safetensors"}, "a library for running language and other AI models", "ai"},
	{[]string{"onnx", "onnxruntime"}, "ONNX, a format and runtime for AI models", "ai"},
	{[]string{"vllm", "ollama", "triton", "langchain", "llama"}, "software for serving or orchestrating AI models", "ai"},
	{[]string{"scikit-learn", "scipy", "pandas", "joblib"}, "a Python library for data analysis and machine learning", "ai"},
}

// component is what is known about the affected software.
type component struct {
	// What names it for someone who has never heard of it, or "".
	What string
	// Role is how it is reached and why it matters, from its job.
	Role role
	// Known is false when Krino has no description of this software and
	// Role was inferred from how it is packaged.
	Known bool
}

// componentOf describes the affected software. When Krino has no entry for
// it, the role is inferred from its name and packaging, which is still
// enough to say how an attacker would get data to it.
func componentOf(pkgs []string, pkgType string) component {
	for _, p := range pkgs {
		name := strings.ToLower(p)
		// A Python library packaged by the distribution is named after the
		// library, not after Python.
		for _, prefix := range []string{"python3-", "python-", "py3-"} {
			if rest := strings.TrimPrefix(name, prefix); rest != name {
				if c, ok := lookupComponent(rest); ok {
					return c
				}
			}
		}
		if c, ok := lookupComponent(name); ok {
			return c
		}
	}
	// Unknown software: say what can be said from what kind of package it is.
	name := ""
	if len(pkgs) > 0 {
		name = strings.ToLower(pkgs[0])
	}
	switch {
	case pkgType == "pypi" || pkgType == "python" || pkgType == "npm" || pkgType == "golang" || pkgType == "maven" || pkgType == "java" || pkgType == "gem" || pkgType == "cargo" ||
		strings.HasPrefix(name, "python3-") || strings.HasPrefix(name, "py3-"):
		return component{Role: role{
			"It is a library the application's own code is built with. An attacker reaches it through the application, by sending input that the application hands to the affected part of the library.",
			"Applications are mostly made of libraries like this, and a flaw in one is a flaw in every application that uses the affected part of it. Whether yours does is what decides how much this matters.",
			"Flaws in libraries like this range from a crash to control of the application that uses them.",
		}}
	case strings.HasPrefix(name, "lib") || strings.HasSuffix(name, "-libs") || strings.HasSuffix(name, "-lib"):
		return component{Role: role{
			"It is a shared library: other programs use it and it does nothing by itself. An attacker reaches it through a program that uses the affected part of it and passes it data from outside.",
			"A flaw in a shared library is inherited by every program that uses the affected part. It matters where one of those programs handles data from people you do not fully trust.",
			"Flaws in shared libraries range from a crash to control of the program that uses them.",
		}}
	}
	return component{Role: role{
		"It is a program or tool that is part of the image. An attacker reaches it either when the application runs it on data from outside, or after they are already inside and can run it themselves.",
		"Everything in an image is something an intruder can use. If the application needs this software, the flaw matters where it handles data from outside. If it does not, removing it from the image removes the flaw.",
		"Flaws in programs like this most often let a prepared input crash them, or run commands with the rights of whoever ran them.",
	}}
}

func lookupComponent(name string) (component, bool) {
	// A Java library is named group:artifact. The artifact is the name
	// people know it by: log4j-core, not org.apache.logging.log4j.
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name = name[i+1:]
	}
	for _, c := range components {
		for _, m := range c.match {
			if startsWithWord(name, m) || startsWithWord(name, "lib"+m) {
				return component{What: c.what, Role: roles[c.role], Known: true}, true
			}
		}
	}
	return component{}, false
}

// startsWithWord reports whether name is word, or word followed by something
// that is not a letter: "curl" matches "curl" and "curl-minimal", "zlib"
// matches "zlib1g", and "java" does not match "javascript-common".
func startsWithWord(name, word string) bool {
	if !strings.HasPrefix(name, word) {
		return false
	}
	if len(name) == len(word) {
		return true
	}
	next := name[len(word)]
	return next < 'a' || next > 'z'
}
