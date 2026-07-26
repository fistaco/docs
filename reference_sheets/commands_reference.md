# Setup
Map "Caps Lock" to "Escape" in Linux
```bash
setxkbmap -option caps:escape
setxkbmap -option  # Reset settings
```

# Troubleshooting
## Compilation
x86_64-w64-mingw32-gcc: fatal error: cannot execute ‘cc1plus’: posix_spawnp: No such file or directory compilation terminated
```Bash
sudo apt install g++-mingw-w64-x86-64
```

CentOS docker container is EOL, so `yum update` gives an error saying mirrorlist.centos.org cannot be resolved.
```bash
# Update repositories
sed -i 's/mirror\.centos\.org/vault.centos.org/g' /etc/yum.repos.d/CentOS-*.repo
sed -i 's/^#.*baseurl=http/baseurl=http/g' /etc/yum.repos.d/CentOS-*.repo
sed -i 's/^mirrorlist=http/#mirrorlist=http/g' /etc/yum.repos.d/CentOS-*.repo

yum update -y
```

## Proxychains
proxychains nmap only showing ports as filtered when you know they're open, e.g., if you've confirmed that with other tools. The solution is to use `sudo` and several nmap flags. You might also have to comment out `proxy_dns` in `/etc/proxychains4.conf`
```bash
sudo proxychains nmap -T4 -sT -Pn -n $ip
```

## SSH
SSH login error: `Load key "id_rsa": error in libcrypto`. This error occurs when the private key is incorrectly formatted. It should have a newline at the end, have UNIX line endings, and have no trailing whitespace at the end of any line.

## MySQL
Error workaround
```bash
ERROR 2026 (HY000): TLS/SSL error: self-signed certificate in certificate chain
# To ignore the error, append `--skip-ssl` to your `mysql` command

ERROR 1129 (HY000): Host '1.1.1.1' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'
# Can be caused by nmap or other brute-forcing solutions, even for a small number of authentication attempts. Just revert the box.
```

## OS
Linux boot fails, but you think you can fix things with a root shell
```bash
# Load into Grub
# Press 'e' on your chosen boot option
# Append the following to linux /boot/vmlinuz-...quiet splash: rw init=/bin/bash
# Press F10 or Ctrl-X
```

# VirtualBox
Kali Linux and VirtualBox don't always work well together immediately. More specifically, the VirtualBox Guest Additions installation on the Kali VM might be broken, which means you won't have proper window size scaling, maybe problems with the clipboard, etc. 

Sometimes, just upgrading everything works well enough
```bash
sudo apt -yy update && sudo apt -yy upgrade
```
Otherwise, try reinstalling them
```bash
sudo apt install -y --reinstall virtualbox-guest-x11
```
