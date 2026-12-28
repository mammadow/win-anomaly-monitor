//! Short labels from command lines, which tell processes of the same program apart:
//! `python.exe [train.py]`, `node.exe [vite.js]`, `msedgewebview2.exe [SearchHost.exe]`.

use crate::winapi;

/// What a command line says about its process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tag {
    /// Nothing worth showing.
    None,
    /// The script, module or command the process runs.
    Text(String),
    /// A helper of another process, such as a multiprocessing worker or a browser's renderer.
    /// It gets the label of the process `pid`, or of its parent if no PID is given, and
    /// `alone` if that process is gone.
    HelperOf {
        pid: Option<u32>,
        alone: Option<&'static str>,
    },
    /// A browser that a program controls. The label of that program is worth adding.
    Driven(&'static str),
}

const MAX_CHARS: usize = 28;

#[derive(Clone, Copy)]
enum Host {
    Python,
    Node,
    Bun,
    PowerShell,
    Cmd,
    Bash,
    Java,
    Dotnet,
    Ruby,
    Wsl,
    Rundll,
    Browser,
}

fn host_of(exe_name: &str) -> Option<Host> {
    let lower = exe_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    Some(match stem {
        "node" => Host::Node,
        "bun" | "deno" => Host::Bun,
        "pwsh" | "powershell" => Host::PowerShell,
        "cmd" => Host::Cmd,
        "bash" | "sh" => Host::Bash,
        "java" | "javaw" => Host::Java,
        "dotnet" => Host::Dotnet,
        "ruby" | "rubyw" => Host::Ruby,
        "wsl" => Host::Wsl,
        "rundll32" => Host::Rundll,
        "chrome" | "chrome-headless-shell" | "chromium" | "msedge" | "brave" | "msedgewebview2" => {
            Host::Browser
        }
        _ => {
            // python.exe, pythonw.exe, python3.exe, python3.14t.exe
            let rest = stem.strip_prefix("python")?;
            let version = |c: char| c.is_ascii_digit() || matches!(c, '.' | 'w' | 't');
            if !rest.chars().all(version) {
                return None;
            }
            Host::Python
        }
    })
}

/// `true` for programs that run many different things, so that their name alone says little.
pub fn needs_tag(exe_name: &str) -> bool {
    host_of(exe_name).is_some()
}

/// Read the command line of `pid` and tag it.
pub fn read_tag(exe_name: &str, pid: u32) -> Tag {
    if !needs_tag(exe_name) {
        return Tag::None;
    }
    winapi::query_process_cmdline_raw(pid)
        .map(|cmdline| tag(exe_name, &cmdline))
        .unwrap_or(Tag::None)
}

/// Tag a process from its program name and its full command line.
pub fn tag(exe_name: &str, cmdline: &str) -> Tag {
    let Some(host) = host_of(exe_name) else {
        return Tag::None;
    };
    let args: Vec<String> = split_cmdline(cmdline).into_iter().skip(1).collect();
    let found = match host {
        Host::Python => {
            let found = find(&args, python_option, &[]);
            if let Some(helper) = python_helper(&args, &found) {
                return helper;
            }
            found
        }
        Host::Node => {
            let found = find(&args, node_option, &[]);
            if let Some(text) = package_script(&args, &found) {
                return Tag::Text(text);
            }
            found
        }
        Host::Bun => find(&args, bun_option, &["run", "x", "task"]),
        Host::PowerShell => find(&args, powershell_option, &[]),
        Host::Cmd => return shell_command(cmdline),
        Host::Bash => find(&args, bash_option, &[]),
        Host::Java => {
            return match find(&args, java_option, &[]) {
                Found::Name(n) => Tag::Text(java_name(&n)),
                _ => Tag::None,
            }
        }
        Host::Dotnet => find(&args, dotnet_option, &["exec", "run", "watch"]),
        Host::Ruby => find(&args, ruby_option, &[]),
        Host::Wsl => find(&args, wsl_option, &[]),
        Host::Rundll => match args.iter().find(|a| !a.starts_with(['-', '/'])) {
            Some(target) => Found::Name(target.clone()),
            None => Found::Nothing,
        },
        Host::Browser => return browser(&args),
    };
    match found {
        Found::Name(n) if is_path(&n) => Tag::Text(shorten_path(&n)),
        Found::Name(n) | Found::Code(n) => Tag::Text(shorten_text(&n)),
        Found::Nothing => Tag::None,
    }
}

/// What an option means for the arguments after it.
enum Opt {
    /// It stands alone.
    Flag,
    /// The next argument is its value.
    Value,
    /// The next argument names what is run.
    Name,
    /// The next argument is code.
    Code,
    /// The name is part of the option itself.
    NameHere(String),
    /// The code is part of the option itself.
    CodeHere(String),
}

#[derive(Debug, PartialEq)]
enum Found {
    Name(String),
    Code(String),
    Nothing,
}

/// The first argument that says what is run. `through` lists subcommands such as `run`, which
/// say less than the argument after them.
fn find(args: &[String], option: fn(&str) -> Opt, through: &[&str]) -> Found {
    let mut passed = Found::Nothing;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        if arg.is_empty() || arg.starts_with('@') {
            continue;
        }
        if arg == "--" {
            if passed != Found::Nothing {
                break;
            }
            continue;
        }
        if arg == "-" {
            return Found::Name("stdin".to_string());
        }
        if !arg.starts_with('-') {
            if through.contains(&arg.as_str()) {
                passed = Found::Name(arg.clone());
                continue;
            }
            return Found::Name(arg.clone());
        }
        let next = args.get(i).cloned();
        match option(arg) {
            Opt::Flag => {}
            Opt::Value => i += 1,
            Opt::Name => return next.map_or(Found::Nothing, Found::Name),
            Opt::Code => return next.map_or(Found::Nothing, Found::Code),
            Opt::NameHere(n) => return Found::Name(n),
            Opt::CodeHere(c) => return Found::Code(c),
        }
    }
    passed
}

fn python_option(opt: &str) -> Opt {
    if opt.starts_with("--") {
        return match opt {
            "--check-hash-based-pycs" => Opt::Value,
            _ => Opt::Flag,
        };
    }
    // Short options can be joined, with the value attached: `-Im module`, `-Wignore`.
    for (i, c) in opt.char_indices().skip(1) {
        let attached = &opt[i + c.len_utf8()..];
        return match (c, attached.is_empty()) {
            ('m', true) => Opt::Name,
            ('m', false) => Opt::NameHere(attached.to_string()),
            ('c', true) => Opt::Code,
            ('c', false) => Opt::CodeHere(attached.to_string()),
            ('W' | 'X', true) => Opt::Value,
            ('W' | 'X', false) => Opt::Flag,
            _ => continue,
        };
    }
    Opt::Flag
}

/// Workers of `multiprocessing` and `joblib` only carry start-up code on their command line.
fn python_helper(args: &[String], found: &Found) -> Option<Tag> {
    let code = match found {
        Found::Code(c) => c.as_str(),
        _ => "",
    };
    let forked = args.iter().any(|a| a == "--multiprocessing-fork");
    if !forked && !code.starts_with("from multiprocessing.") {
        return None;
    }
    let pid = code.split_once("parent_pid=").and_then(|(_, rest)| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    });
    Some(Tag::HelperOf {
        pid,
        alone: Some("multiprocessing worker"),
    })
}

fn node_option(opt: &str) -> Opt {
    match opt {
        "-e" | "--eval" | "-p" | "--print" | "-pe" => Opt::Code,
        "--run" => Opt::Name,
        "-r"
        | "--require"
        | "--import"
        | "--loader"
        | "--experimental-loader"
        | "-C"
        | "--conditions"
        | "--env-file"
        | "--env-file-if-exists"
        | "--title"
        | "--watch-path"
        | "--diagnostic-dir"
        | "--redirect-warnings"
        | "--openssl-config"
        | "--test-reporter"
        | "--test-name-pattern" => Opt::Value,
        _ => Opt::Flag,
    }
}

/// `npm run dev` for `node.exe …\npm-cli.js run dev`.
fn package_script(args: &[String], found: &Found) -> Option<String> {
    let Found::Name(script) = found else {
        return None;
    };
    let manager = match file_name(script).to_ascii_lowercase().as_str() {
        "npm-cli.js" => "npm",
        "npx-cli.js" => "npx",
        "pnpm.cjs" | "pnpm.js" => "pnpm",
        "yarn.js" | "yarn.cjs" => "yarn",
        _ => return None,
    };
    let at = args.iter().position(|a| a == script)?;
    let words = args[at + 1..]
        .iter()
        .filter(|a| !a.starts_with('-'))
        .take(2)
        .map(String::as_str);
    Some(shorten_text(
        &std::iter::once(manager)
            .chain(words)
            .collect::<Vec<_>>()
            .join(" "),
    ))
}

fn bun_option(opt: &str) -> Opt {
    match opt {
        "-e" | "--eval" | "-p" | "--print" => Opt::Code,
        "-r" | "--preload" | "--cwd" | "-c" | "--config" | "--filter" | "--import-map"
        | "--lock" | "--cert" | "--location" | "-L" | "--log-level" | "--env-file" => Opt::Value,
        _ => Opt::Flag,
    }
}

fn powershell_option(opt: &str) -> Opt {
    let name = opt.trim_start_matches('-').to_ascii_lowercase();
    // Parameters may be shortened as long as they stay unambiguous.
    let is = |full: &str, shortest: usize| name.len() >= shortest && full.starts_with(&name);
    if is("file", 1) {
        Opt::Name
    } else if is("command", 1) || matches!(name.as_str(), "commandwithargs" | "cwa") {
        Opt::Code
    } else if is("encodedcommand", 1) || name == "ec" {
        Opt::NameHere("encoded command".to_string())
    } else if is("executionpolicy", 2)
        || is("windowstyle", 1)
        || is("workingdirectory", 2)
        || is("version", 1)
        || is("outputformat", 1)
        || is("inputformat", 2)
        || is("configurationname", 3)
        || is("configurationfile", 3)
        || is("custompipename", 2)
        || is("settingsfile", 2)
        || is("psconsolefile", 1)
        || matches!(name.as_str(), "ep" | "wd" | "of" | "if")
    {
        Opt::Value
    } else {
        Opt::Flag
    }
}

fn bash_option(opt: &str) -> Opt {
    match opt {
        "--rcfile" | "--init-file" | "-O" | "-o" => Opt::Value,
        _ if !opt.starts_with("--") && opt.contains('c') => Opt::Code,
        _ => Opt::Flag,
    }
}

fn java_option(opt: &str) -> Opt {
    match opt {
        "-jar" | "-m" | "--module" => Opt::Name,
        "-cp"
        | "-classpath"
        | "--class-path"
        | "-p"
        | "--module-path"
        | "--upgrade-module-path"
        | "--add-modules"
        | "--limit-modules"
        | "--add-exports"
        | "--add-opens"
        | "--add-reads"
        | "--patch-module" => Opt::Value,
        _ => Opt::Flag,
    }
}

/// `GradleDaemon` for `org.gradle.launcher.daemon.bootstrap.GradleDaemon`.
fn java_name(target: &str) -> String {
    let file = file_name(target);
    if file.to_ascii_lowercase().ends_with(".jar") {
        return shorten_text(file);
    }
    shorten_text(file.rsplit('.').next().unwrap_or(file))
}

fn dotnet_option(opt: &str) -> Opt {
    match opt {
        "--project" => Opt::Name,
        "--fx-version"
        | "--roll-forward"
        | "--additionalprobingpath"
        | "--additional-deps"
        | "--depsfile"
        | "--runtimeconfig"
        | "-c"
        | "--configuration"
        | "-f"
        | "--framework"
        | "-r"
        | "--runtime" => Opt::Value,
        _ => Opt::Flag,
    }
}

fn ruby_option(opt: &str) -> Opt {
    match opt {
        "-e" => Opt::Code,
        "-r" | "-I" | "-C" | "-E" => Opt::Value,
        _ => Opt::Flag,
    }
}

fn wsl_option(opt: &str) -> Opt {
    match opt {
        "-d" | "--distribution" | "-e" | "--exec" => Opt::Name,
        "-u" | "--user" | "--cd" | "--shell-type" | "--distribution-id" => Opt::Value,
        _ => Opt::Flag,
    }
}

/// The command after `cmd /c` or `cmd /k`. It has quoting rules of its own: with
/// `/c ""C:\My App\run.bat" arg"` only the outer quotes are removed.
fn shell_command(cmdline: &str) -> Tag {
    let rest = after_program(cmdline);
    let lower = rest.to_ascii_lowercase();
    let Some(at) = ["/c", "/k"].iter().filter_map(|s| lower.find(s)).min() else {
        return Tag::None;
    };
    let mut command = rest[at + 2..].trim();
    if command.starts_with("\"\"") {
        command = &command[1..];
    }
    let target = match command.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or(quoted),
        None => {
            let word = command.split_whitespace().next().unwrap_or("");
            // `npm run dev` says more than `npm`, `C:\tools\run.bat --now` less than `run.bat`.
            if word.contains(['\\', '/']) {
                word
            } else {
                command
            }
        }
    };
    if target.trim().is_empty() {
        Tag::None
    } else if is_path(target) {
        Tag::Text(shorten_path(target))
    } else {
        Tag::Text(shorten_text(target))
    }
}

fn browser(args: &[String]) -> Tag {
    let value = |name: &str| args.iter().find_map(|a| a.strip_prefix(name));
    if value("--type=").is_some() {
        return Tag::HelperOf {
            pid: None,
            alone: None,
        };
    }
    // The program that shows its window with WebView2.
    if let Some(app) = value("--webview-exe-name=") {
        return Tag::Text(shorten_path(app));
    }
    let has = |name: &str| {
        args.iter().any(|a| {
            a.strip_prefix(name)
                .is_some_and(|r| r.is_empty() || r.starts_with('='))
        })
    };
    if has("--headless") {
        Tag::Driven("headless")
    } else if has("--enable-automation")
        || has("--remote-debugging-pipe")
        || has("--remote-debugging-port")
    {
        Tag::Driven("automated")
    } else {
        Tag::None
    }
}

/// Everything after the program name, which is quoted if it contains spaces.
fn after_program(cmdline: &str) -> &str {
    let s = cmdline.trim_start();
    match s.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').map_or("", |(_, rest)| rest),
        None => s.find(char::is_whitespace).map_or("", |at| &s[at..]),
    }
}

/// Split a command line the way programs do: quotes group, and `\"` is a quote character.
fn split_cmdline(cmdline: &str) -> Vec<String> {
    let rest = after_program(cmdline);
    let program = cmdline[..cmdline.len() - rest.len()]
        .trim()
        .trim_matches('"');
    let mut out = vec![program.to_string()];

    let mut cur = String::new();
    let mut in_arg = false;
    let mut in_quotes = false;
    let mut backslashes = 0;
    for ch in rest.chars() {
        if ch == '\\' {
            backslashes += 1;
            in_arg = true;
            continue;
        }
        if ch == '"' {
            // Backslashes are only special in front of a quote.
            cur.extend(std::iter::repeat_n('\\', backslashes / 2));
            if backslashes % 2 == 1 {
                cur.push('"');
            } else {
                in_quotes = !in_quotes;
            }
            backslashes = 0;
            in_arg = true;
            continue;
        }
        cur.extend(std::iter::repeat_n('\\', backslashes));
        backslashes = 0;
        if ch.is_whitespace() && !in_quotes {
            if in_arg {
                out.push(std::mem::take(&mut cur));
                in_arg = false;
            }
        } else {
            cur.push(ch);
            in_arg = true;
        }
    }
    cur.extend(std::iter::repeat_n('\\', backslashes));
    if in_arg {
        out.push(cur);
    }
    out
}

/// A path rather than a command: absolute, or without blanks.
fn is_path(s: &str) -> bool {
    let b = s.as_bytes();
    let absolute =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    absolute || s.starts_with("\\\\") || !s.contains(char::is_whitespace)
}

fn file_name(path: &str) -> &str {
    path.trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
}

/// The file name, with the folder in front if the name is one that every project has.
fn shorten_path(path: &str) -> String {
    let file = file_name(path);
    let lower = file.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower);
    let has_extension = lower.contains('.');
    if has_extension
        && matches!(
            stem,
            "index"
                | "main"
                | "__init__"
                | "__main__"
                | "server"
                | "cli"
                | "app"
                | "run"
                | "start"
                | "setup"
        )
    {
        let folder = path
            .trim_end_matches(['\\', '/'])
            .strip_suffix(file)
            .map(file_name)
            .unwrap_or("");
        if !folder.is_empty() && !folder.ends_with(':') && !matches!(folder, "." | "..") {
            return shorten_text(&format!("{}/{}", folder, file));
        }
    }
    shorten_text(file)
}

/// One line of at most [`MAX_CHARS`] characters.
fn shorten_text(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > MAX_CHARS {
        let start: String = line.chars().take(MAX_CHARS - 3).collect();
        format!("{}...", start)
    } else {
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag_of(cmdline: &str) -> Tag {
        let program = split_cmdline(cmdline).remove(0);
        tag(file_name(&program), cmdline)
    }

    #[test]
    fn a_label_names_what_is_run_and_not_the_options_before_it() {
        for (cmdline, expected) in [
            (
                r#""C:\Python314\python.exe" -u -m uvicorn app.main:app"#,
                "uvicorn",
            ),
            (r"python.exe -X utf8 train.py --epochs 5", "train.py"),
            (
                r"python3.14.exe -Xutf8 -W ignore D:\jobs\train.py",
                "train.py",
            ),
            (r"python.exe -Im pip install numpy", "pip"),
            (r#"python.exe -c "print(1)""#, "print(1)"),
            (r"python.exe - < script", "stdin"),
            (
                r#"node.exe "C:\web\src\server.js" --port 3000"#,
                "src/server.js",
            ),
            (
                r"node.exe --max-old-space-size=4096 -r dotenv C:\web\vite\bin\vite.js",
                "vite.js",
            ),
            (
                r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\npm-cli.js" run dev"#,
                "npm run dev",
            ),
            (r"bun.exe run --watch src\index.ts", "src/index.ts"),
            (
                r"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\tools\backup.ps1",
                "backup.ps1",
            ),
            (r#"pwsh.exe -nop -ep bypass -c "Get-Date""#, "Get-Date"),
            (r"powershell.exe -enc SQBFAFgA", "encoded command"),
            (r#"cmd.exe /d /s /c "npm run dev""#, "npm run dev"),
            (
                r#"cmd.exe /c ""C:\My Tools\run.bat" --now""#,
                "My Tools/run.bat",
            ),
            (r#"bash.exe -lc "make all""#, "make all"),
            (
                r"java.exe -Xmx2g -cp a.jar;b.jar org.gradle.launcher.GradleDaemon 8.10",
                "GradleDaemon",
            ),
            (r#"javaw.exe -jar "C:\Games\launcher.jar""#, "launcher.jar"),
            (r"dotnet.exe exec C:\api\bin\Api.dll", "Api.dll"),
            (r"dotnet.exe run -c Release --project src\Api", "Api"),
            (r"wsl.exe -d Ubuntu --cd ~", "Ubuntu"),
            (
                r"rundll32.exe shell32.dll,Control_RunDLL",
                "shell32.dll,Control_RunDLL",
            ),
            (
                r"msedgewebview2.exe --embedded-browser-webview=1 --webview-exe-name=SearchHost.exe",
                "SearchHost.exe",
            ),
        ] {
            assert_eq!(tag_of(cmdline), Tag::Text(expected.into()), "{cmdline}");
        }
    }

    #[test]
    fn a_long_label_is_cut_off() {
        let Tag::Text(label) = tag_of(r"python.exe a_script_with_a_name_that_goes_on_and_on.py")
        else {
            panic!("no label");
        };
        assert_eq!(label, "a_script_with_a_name_that...");
        assert_eq!(label.chars().count(), MAX_CHARS);
    }

    #[test]
    fn helpers_and_controlled_browsers_point_to_another_process() {
        let worker = r#"python.exe "-c" "from multiprocessing.spawn import spawn_main; spawn_main(parent_pid=4242, pipe_handle=1234)" "--multiprocessing-fork""#;
        assert_eq!(
            tag_of(worker),
            Tag::HelperOf {
                pid: Some(4242),
                alone: Some("multiprocessing worker"),
            }
        );
        assert_eq!(
            tag_of("chrome.exe --type=renderer --lang=en"),
            Tag::HelperOf {
                pid: None,
                alone: None,
            }
        );
        for (cmdline, how) in [
            (
                "chrome.exe --headless=new --remote-debugging-pipe",
                "headless",
            ),
            ("msedge.exe --remote-debugging-port=9222", "automated"),
        ] {
            assert_eq!(tag_of(cmdline), Tag::Driven(how), "{cmdline}");
        }
    }

    #[test]
    fn programs_without_anything_to_add_keep_their_name() {
        for cmdline in [
            "chrome.exe",
            "python.exe",
            "powershell.exe -NoLogo",
            "cmd.exe",
            r#""C:\Windows\notepad.exe" notes.txt"#,
            "",
        ] {
            assert_eq!(tag_of(cmdline), Tag::None, "{cmdline}");
        }
        assert!(!needs_tag("notepad.exe"));
        assert!(!needs_tag("pythonista.exe"));
    }
}
