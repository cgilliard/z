use crate::config::NodeConfig;
use crate::error::Error;
use crate::logger::{Config, Logger};
use std::path::{Path, PathBuf};

/// The node as a whole: what is started with a configuration and runs by it.
pub struct Server {
	config: NodeConfig,
	/// The directory a log goes in when the configuration gives it no path.
	logs_path: PathBuf,
	/// The main log, once the server is started.
	main_log: Option<Logger>,
}

impl Server {
	/// A server that runs by `config` and keeps in `logs_path` each log
	/// that `config` gives no path of its own.
	pub fn new(config: NodeConfig, logs_path: PathBuf) -> Self {
		Self {
			config,
			logs_path,
			main_log: None,
		}
	}

	/// Starts the node: opens the main log and writes the configuration to it.
	pub fn start(&mut self) -> Result<(), Error> {
		let mut main_log = Logger::logger(Config {
			path: self.config.main_log_path(&self.logs_path),
			max_age: self.config.main_log_max_age,
			max_size: self.config.main_log_max_size,
		});
		self.log_config(&mut main_log)?;
		self.main_log = Some(main_log);
		Ok(())
	}

	/// Writes the configuration to `log` and to the standard error, with the
	/// path of each log as it is used, not as it was given.
	fn log_config(&self, log: &mut Logger) -> Result<(), Error> {
		let c = &self.config;
		let dir = &self.logs_path;
		log.log_all("Configuration:")?;
		log.log_all(&format!("  logs_path: {}", dir.display()))?;
		log.log_all(&format!("  main_log: {}", c.main_log_path(dir).display()))?;
		log.log_all(&format!("  main_log_max_age: {}", c.main_log_max_age))?;
		log.log_all(&format!("  main_log_max_size: {}", c.main_log_max_size))?;
		log.log_all(&format!("  stat_log: {}", c.stat_log_path(dir).display()))?;
		log.log_all(&format!("  stat_log_max_age: {}", c.stat_log_max_age))?;
		log.log_all(&format!("  stat_log_max_size: {}", c.stat_log_max_size))?;
		log.log_all(&format!(
			"  request_log: {}",
			c.request_log_path(dir).display()
		))?;
		log.log_all(&format!(
			"  request_log_max_age: {}",
			c.request_log_max_age
		))?;
		log.log_all(&format!(
			"  request_log_max_size: {}",
			c.request_log_max_size
		))?;
		log.log_all(&format!("  no_mine: {}", c.no_mine))?;
		Ok(())
	}

	/// The configuration this server runs by.
	pub fn config(&self) -> &NodeConfig {
		&self.config
	}

	/// The directory a log goes in when the configuration gives it no path.
	pub fn logs_path(&self) -> &Path {
		&self.logs_path
	}
}

#[cfg(test)]
mod test {
	use crate::config::NodeConfig;
	use crate::server::Server;
	use std::path::{Path, PathBuf};
	use std::{env, fs};

	#[test]
	fn server_new() {
		let mut config = NodeConfig::default();
		config.no_mine = true;
		let server = Server::new(config.clone(), PathBuf::from("/logs"));
		assert_eq!(server.config(), &config);
		assert_eq!(server.logs_path(), Path::new("/logs"));
		assert!(server.main_log.is_none());
	}

	#[test]
	fn server_start() {
		let dir = env::temp_dir().join("server_start");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		// With no log given, the main log is `main.log` in the directory.
		let mut config = NodeConfig::default();
		config.main_log_max_size = 1_000_000;
		config.no_mine = true;
		let mut server = Server::new(config, dir.clone());
		server.start().unwrap();
		assert!(server.main_log.is_some());

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 12);
		assert!(lines[0].ends_with("] Configuration:"));
		let has = |text: String| lines.iter().any(|l| l.ends_with(&text));
		assert!(has(format!("  logs_path: {}", dir.display())));
		assert!(has(format!("  main_log: {}", dir.join("main.log").display())));
		assert!(has(format!("  stat_log: {}", dir.join("stat.log").display())));
		assert!(has(format!(
			"  request_log: {}",
			dir.join("request.log").display()
		)));
		assert!(has(String::from("  main_log_max_size: 1000000")));
		assert!(has(String::from("  main_log_max_age: 0")));
		assert!(has(String::from("  no_mine: true")));

		// The other logs are not made yet.
		assert!(!dir.join("stat.log").exists());
		assert!(!dir.join("request.log").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_start_logs_given() {
		let dir = env::temp_dir().join("server_start_logs_given");
		let _ = fs::remove_dir_all(&dir);
		let logs = dir.join("logs");
		fs::create_dir_all(&logs).unwrap();

		// A log that is given goes where it is given; the others, in the
		// directory.
		let mut config = NodeConfig::default();
		config.main_log = Some(dir.join("mine.log"));
		config.request_log = Some(dir.join("elsewhere").join("request.log"));
		let mut server = Server::new(config, logs.clone());
		server.start().unwrap();

		let s = fs::read_to_string(dir.join("mine.log")).unwrap();
		let has = |text: String| s.lines().any(|l| l.ends_with(&text));
		assert!(has(format!("  logs_path: {}", logs.display())));
		assert!(has(format!("  main_log: {}", dir.join("mine.log").display())));
		assert!(has(format!("  stat_log: {}", logs.join("stat.log").display())));
		assert!(has(format!(
			"  request_log: {}",
			dir.join("elsewhere").join("request.log").display()
		)));
		assert!(!logs.join("main.log").exists());
		let _ = fs::remove_dir_all(&dir);
	}
}
