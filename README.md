# certmon
TLS/SSL Certificate Monitor

## Usage

```
certmon [OPTIONS] <COMMAND>

Commands:
  generate-config  Generate a template configuration file
  run              Check all domains once and print a report
  daemon           Run as a daemon, checking at the configured interval

Options:
      --config <CONFIG>  Path to config file [default: certmon.toml]
  -v, --verbose...       Increase verbosity (-v, -vv, -vvv)
```

### Quick start

```sh
# Generate a template config
certmon generate-config -o certmon.toml

# Edit the config to add your domains, then run a one-shot check
certmon --config certmon.toml run
```

## systemd service

A systemd unit file is provided in `infrastructure/certmon.service`. It expects the binary at `/usr/local/bin/certmon` and the config at `/etc/certmon.toml`.

### Installation

```sh
# Build and install the binary
cargo build --release
sudo cp target/release/certmon /usr/local/bin/certmon

# Create a config file
sudo certmon generate-config -o /etc/certmon.toml
# Edit /etc/certmon.toml with your domains and SMTP settings

# Install and start the service
sudo cp infrastructure/certmon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now certmon
```

### Managing the service

```sh
sudo systemctl status certmon    # Check status
sudo journalctl -u certmon -f    # Follow logs
sudo systemctl restart certmon   # Restart after config changes
```
