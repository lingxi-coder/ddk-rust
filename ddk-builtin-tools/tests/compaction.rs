//! What agents see of their files once a summary has taken the place of what they had read.

mod common;

use std::fs::File;
use std::time::{Duration, SystemTime};

use ddk_builtin_tools::{BuiltinToolsBuilder, PermissionMode};
use ddk_core::{Content, Event, IntraCompactionConfig, Part, RunConfig, SessionId, UserId};
use ddk_runner::Runner;
use serde_json::{Value, json};

use common::{DOT, Desk, coder, results, run, runner, sessions};

/// A file of the test that was changed `seconds` ago.
fn older(desk: &Desk, name: &str, text: &str, seconds: u64) -> String {
    let path = desk.write(name, text);
    let changed = SystemTime::now() - Duration::from_secs(seconds);
    File::options().write(true).open(&path).unwrap().set_modified(changed).unwrap();
    path
}

fn editor(desk: &Desk) -> BuiltinToolsBuilder {
    desk.tools().permission_mode(PermissionMode::AcceptEdits).tools(["Read", "Write", "Edit"])
}

fn read(path: &str) -> String {
    format!("Read {}", json!({ "file_path": path }))
}

fn edit(path: &str, old: &str, new: &str) -> String {
    format!("Edit {}", json!({ "file_path": path, "old_string": old, "new_string": new }))
}

/// What a file looks like that is shown again.
fn shown(path: &str, lines: &str) -> Vec<String> {
    vec![
        format!(
            "<system-reminder>\nCalled the Read tool with the following input: {}\n\
             </system-reminder>\n",
            json!({ "file_path": path })
        ),
        format!("<system-reminder>\nResult of calling the Read tool:\n{lines}\n</system-reminder>"),
    ]
}

/// What the agent is told of a file that is too long to show it again.
fn mentioned(path: &str) -> Vec<String> {
    vec![format!(
        "<system-reminder>\nNote: {path} was read before the last conversation was summarized, but \
         the contents are too large to include. Use Read tool if you need to access it.\n\
         </system-reminder>"
    )]
}

/// The texts of what `event`, which records a summary, gives back.
fn given_back(event: &Event) -> Vec<Vec<String>> {
    let compaction = event.actions.compaction.as_ref().expect("a summary");
    let texts = |content: &Content| -> Vec<String> {
        assert_eq!(content.role, "user");
        content.parts.iter().map(|part| part.text().unwrap().to_owned()).collect()
    };
    compaction.restored_content.iter().map(texts).collect()
}

async fn compact(runner: &Runner) -> Event {
    let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s1").unwrap());
    runner.compact(user, session, None).await.unwrap()
}

fn said(events: &[Event]) -> Vec<Value> {
    results(&json!(events.last().unwrap().content().unwrap().parts[0].text().unwrap()))
}

#[tokio::test]
async fn an_agent_sees_the_files_again_that_it_had_read_last() {
    for in_another_process in [false, true] {
        let desk = Desk::new();
        let notes = older(&desk, "notes.txt", "one\n", 40);
        let empty = older(&desk, "empty.txt", "", 30);
        let long = older(&desk, "long.txt", &"word ".repeat(4_100), 20);
        let gone = older(&desk, "gone.txt", "gone", 10);
        let made = desk.path("made.txt");
        let write = format!("Write {}", json!({ "file_path": made, "content": "a\nb" }));
        let work = [&notes, &empty, &long, &gone].map(|path| read(path));
        let work = format!("{}\n{write}", work.join("\n"));

        let sessions = sessions().await;
        let coders = || runner(coder(&editor(&desk).build().unwrap()), sessions.clone());
        let mut runner = coders();
        run(&runner, &work, RunConfig::default()).await;
        desk.write("notes.txt", "two\n");
        std::fs::remove_file(gone).unwrap();
        let expected = [
            shown(&made, "1\ta\n2\tb"),
            mentioned(&long),
            shown(
                &empty,
                "<system-reminder>Warning: the file exists but the contents are \
                 empty.</system-reminder>",
            ),
            shown(&notes, "1\ttwo\n2\t"),
        ];
        assert_eq!(given_back(&compact(&runner).await), expected);

        // It can change what it sees. The long one it has to read again.
        if in_another_process {
            runner = coders();
        }
        let work = [edit(&notes, "two", "three"), edit(&made, "b", "c"), edit(&long, "word", "")];
        let said = said(&run(&runner, &work.join("\n"), RunConfig::default()).await);
        assert!(said[2].to_string().contains("File has not been read yet"), "{said:?}");
        assert_eq!(
            (desk.read("notes.txt"), desk.read("made.txt")),
            ("three\n".into(), "a\nc".into())
        );
    }
}

#[tokio::test]
async fn no_more_than_five_files_come_back_and_none_that_is_forbidden_now() {
    let desk = Desk::new();
    let files: Vec<_> =
        (1..=7).map(|n| older(&desk, &format!("{n}.txt"), &format!("page {n}"), n)).collect();
    let work: Vec<_> = files.iter().map(|path| read(path)).collect();
    let sessions = sessions().await;
    let first = runner(coder(&editor(&desk).build().unwrap()), sessions.clone());
    run(&first, &work.join("\n"), RunConfig::default()).await;
    let page = |n: usize| shown(&files[n - 1], &format!("1\tpage {n}"));
    assert_eq!(given_back(&compact(&first).await), [1, 2, 3, 4, 5].map(page));

    // Later runs know from the conversation what the agent sees, the last file first.
    let careful = editor(&desk).deny("Read(./4.txt)").build().unwrap();
    let careful = runner(coder(&careful), sessions);
    run(&careful, &read(&files[6]), RunConfig::default()).await;
    assert_eq!(given_back(&compact(&careful).await), [7, 5, 3, 2].map(page));
}

#[tokio::test]
async fn a_file_that_stays_in_the_conversation_is_not_shown_twice() {
    let desk = Desk::new();
    // Three files of about 3,000 tokens each. Two are more than the unchanged ones may have.
    let text = "word ".repeat(2_400);
    let [first, second, last] = [("a.txt", 10), ("b.txt", 20), ("c.txt", 5)]
        .map(|(name, age)| older(&desk, name, &text, age));
    let tools = editor(&desk).build().unwrap();
    let runner = runner(coder(&tools), sessions().await);
    // The tools have about 2,000 tokens. Nobody knows how much the model takes in, so the last
    // answer stays, with the file it asked for.
    let config = RunConfig {
        intra_compaction: Some(IntraCompactionConfig::at_tokens(9_500)),
        ..Default::default()
    };
    let work = [&first, &second, &last].map(|path| read(path)).join("\n");
    let events = run(&runner, &work, config).await;
    let summaries: Vec<_> =
        events.iter().filter(|event| event.actions.compaction.is_some()).collect();
    let [summary] = summaries[..] else { panic!("{} summaries", summaries.len()) };
    assert_eq!(given_back(summary), [shown(&first, &format!("1\t{text}")), mentioned(&second)]);
}

#[tokio::test]
async fn without_a_tool_that_reads_nothing_is_shown() {
    let desk = Desk::new();
    let notes = desk.path("notes.txt");
    let writes = desk.tools().permission_mode(PermissionMode::AcceptEdits).tools(["Write", "Edit"]);
    let runner = runner(coder(&writes.build().unwrap()), sessions().await);
    let write = format!("Write {}", json!({ "file_path": notes, "content": "one" }));
    run(&runner, &write, RunConfig::default()).await;
    assert!(given_back(&compact(&runner).await).is_empty());
    // It could not read the file to change it, so what it knows stays.
    run(&runner, &edit(&notes, "one", "two"), RunConfig::default()).await;
    assert_eq!(desk.read("notes.txt"), "two");
}

#[tokio::test]
async fn a_picture_is_not_shown_as_text() {
    let desk = Desk::new();
    let dot = desk.path("dot.png");
    std::fs::write(&dot, DOT).unwrap();
    let runner = runner(coder(&editor(&desk).build().unwrap()), sessions().await);
    let events = run(&runner, &read(&dot), RunConfig::default()).await;
    let pictures = events.iter().filter_map(Event::content).flat_map(|content| &content.parts);
    let has_data = |part: &Part| {
        matches!(part, Part::FunctionResponse { function_response, .. }
            if !function_response.inline_data.is_empty())
    };
    assert_eq!(pictures.filter(|part| has_data(part)).count(), 1);
    assert!(given_back(&compact(&runner).await).is_empty());
}
