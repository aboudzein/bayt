//! A step-by-step walkthrough of `opensecond-agent-turn` in one Space with three agents:
//!
//! - `assistant`, `active` in `#launch`;
//! - `critic`, `listen` in `#launch`, opted in to one session across public Channels;
//! - `scribe`, `mention` in `#launch`, and the owner of a Task.
//!
//! Run with `cargo run -p opensecond-agent-turn --example walkthrough`.

use std::error::Error;

use opensecond_agent_turn::{
    AGENTS_PAUSED_LINE, AgentId, Decision, DeltaLimits, LaneKey, LanePolicy, ListenVerdict,
    ListenVerdicts, MAX_DELTA_MESSAGES, MessageId, MessageMeta, ParticipationMode, PersonId,
    Roster, Routing, ScopeContext, ScopeId, SpaceId, ThreadParent, TurnOutcome, TurnRequest,
    TurnRouter, Visibility, build_delta_slice,
};

type Res<T> = Result<T, Box<dyn Error>>;

struct World {
    router: TurnRouter,
    launch: ScopeContext,
    roster: Roster,
    log: Vec<MessageMeta>,
    dana: PersonId,
    assistant: AgentId,
    critic: AgentId,
    scribe: AgentId,
}

fn main() -> Res<()> {
    println!("=== opensecond-agent-turn walkthrough: three agents in #launch ===");
    let assistant = AgentId::new("assistant")?;
    let critic = AgentId::new("critic")?;
    let scribe = AgentId::new("scribe")?;
    let launch = ScopeContext::channel(
        SpaceId::new("team")?,
        ScopeId::new("launch")?,
        Visibility::Public,
    );
    let roster = Roster::new()
        .with_member(
            assistant.clone(),
            ParticipationMode::Active,
            LanePolicy::PerChannel,
        )
        .with_member(
            critic.clone(),
            ParticipationMode::Listen,
            LanePolicy::PerAgent,
        )
        .with_member(
            scribe.clone(),
            ParticipationMode::Mention,
            LanePolicy::PerChannel,
        );
    let mut w = World {
        router: TurnRouter::default(),
        launch,
        roster,
        log: Vec::new(),
        dana: PersonId::new("dana")?,
        assistant,
        critic,
        scribe,
    };

    let assistant_lane = act_1_modes(&mut w)?;
    act_2_single_flight(&mut w, &assistant_lane)?;
    act_3_mentions(&mut w)?;
    act_4_at_least_once(&mut w)?;
    act_5_thread_guest(&w)?;
    act_6_hop_limit(&mut w)?;
    act_7_task_lane(&w)?;
    act_8_elision(&w)?;

    println!("\nWalkthrough passed.");
    Ok(())
}

fn post(w: &mut World, meta: MessageMeta, verdicts: &ListenVerdicts) -> Res<Routing> {
    let trigger = meta.id;
    w.log.push(meta);
    let routing = w.router.route(&TurnRequest {
        scope: &w.launch,
        roster: &w.roster,
        log: &w.log,
        trigger,
        verdicts,
    })?;
    print_routing(&routing);
    Ok(routing)
}

fn print_routing(routing: &Routing) {
    for decision in &routing.decisions {
        match decision {
            Decision::Start {
                lane,
                agent,
                slice,
                why,
            } => println!(
                "    {agent:<9} START  on {lane}  ({why:?}) slice {:?}",
                slice.messages.iter().map(|m| m.get()).collect::<Vec<_>>()
            ),
            Decision::Queue { lane, agent } => println!("    {agent:<9} QUEUE  behind {lane}"),
            Decision::Skip { agent, reason } => println!("    {agent:<9} skip   {reason:?}"),
        }
    }
    for invitation in &routing.invitations {
        println!(
            "    invitation: {} in {} -> {:?}",
            invitation.agent, invitation.scope, invitation.kind
        );
    }
    if routing.show_pause_line {
        println!("    scope shows: \"{AGENTS_PAUSED_LINE}\"");
    }
}

fn started_lane(routing: &Routing, agent: &AgentId) -> Res<LaneKey> {
    match routing.for_agent(agent) {
        Some(Decision::Start { lane, .. }) => Ok(lane.clone()),
        other => Err(format!("{agent} should start, got {other:?}").into()),
    }
}

fn act_1_modes(w: &mut World) -> Res<LaneKey> {
    println!("\n--- Act 1: participation modes ---");
    println!("  #1 dana: \"Draft the launch note for Thursday.\" (critic's verdict: quiet)");
    let verdicts = ListenVerdicts::from([(w.critic.clone(), ListenVerdict::Quiet)]);
    let msg = MessageMeta::person(MessageId::new(1), w.dana.clone(), 36);
    let routing = post(w, msg, &verdicts)?;
    started_lane(&routing, &w.assistant)
}

fn act_2_single_flight(w: &mut World, assistant_lane: &LaneKey) -> Res<()> {
    println!("\n--- Act 2: single-flight lanes ---");
    println!("  #2 and #3 arrive while the assistant's turn is still running.");
    let quiet = ListenVerdicts::from([(w.critic.clone(), ListenVerdict::Quiet)]);
    post(
        w,
        MessageMeta::person(MessageId::new(2), w.dana.clone(), 28),
        &quiet,
    )?;
    println!("  #3 dana: \"Is the pricing claim in it defensible?\" (critic's verdict: respond)");
    let respond = ListenVerdicts::from([(w.critic.clone(), ListenVerdict::Respond)]);
    let routing = post(
        w,
        MessageMeta::person(MessageId::new(3), w.dana.clone(), 39),
        &respond,
    )?;
    let critic_lane = started_lane(&routing, &w.critic)?;
    w.router.finish_turn(&critic_lane, TurnOutcome::Replied)?;

    let done = w.router.finish_turn(assistant_lane, TurnOutcome::Replied)?;
    println!(
        "  assistant replies; cursor moved: {}; pending triggers: {:?}",
        done.cursor_moved,
        done.pending
            .iter()
            .map(|p| p.trigger.get())
            .collect::<Vec<_>>()
    );
    for pending in &done.pending {
        let routing = w.router.resume(
            &TurnRequest {
                scope: &w.launch,
                roster: &w.roster,
                log: &w.log,
                trigger: pending.trigger,
                verdicts: &quiet,
            },
            &w.assistant,
        )?;
        println!("  one follow-up turn covers everything that arrived:");
        print_routing(&routing);
        let lane = started_lane(&routing, &w.assistant)?;
        w.router.finish_turn(&lane, TurnOutcome::Replied)?;
    }
    Ok(())
}

fn act_3_mentions(w: &mut World) -> Res<()> {
    println!("\n--- Act 3: a mention silences everyone else ---");
    println!("  #4 dana: \"@scribe file this as Thursday's announcement.\"");
    let respond = ListenVerdicts::from([(w.critic.clone(), ListenVerdict::Respond)]);
    let msg =
        MessageMeta::person(MessageId::new(4), w.dana.clone(), 44).mentioning([w.scribe.clone()]);
    let routing = post(w, msg, &respond)?;
    let lane = started_lane(&routing, &w.scribe)?;
    w.router.finish_turn(&lane, TurnOutcome::Replied)?;
    println!(
        "  assistant's cursor stays at {:?}: #4 waits in its next slice",
        w.router
            .cursors()
            .get(&w.launch.scope, &w.assistant)
            .map(MessageId::get)
    );
    Ok(())
}

fn act_4_at_least_once(w: &mut World) -> Res<()> {
    println!("\n--- Act 4: at-least-once cursors ---");
    println!("  #5 dana: \"Go ahead and post it.\" The assistant's turn fails half-way.");
    let none = ListenVerdicts::new();
    let routing = post(
        w,
        MessageMeta::person(MessageId::new(5), w.dana.clone(), 22),
        &none,
    )?;
    let lane = started_lane(&routing, &w.assistant)?;
    let done = w.router.finish_turn(&lane, TurnOutcome::Failed)?;
    println!("  turn failed; cursor moved: {}", done.cursor_moved);
    println!("  #6 dana: \"Retry?\"");
    let routing = post(
        w,
        MessageMeta::person(MessageId::new(6), w.dana.clone(), 6),
        &none,
    )?;
    let lane = started_lane(&routing, &w.assistant)?;
    w.router.finish_turn(&lane, TurnOutcome::Replied)?;
    println!("  the retry's slice repeats #4 and #5: nothing was lost");
    Ok(())
}

fn act_5_thread_guest(w: &World) -> Res<()> {
    println!("\n--- Act 5: a thread guest ---");
    let thread = ScopeContext::thread(
        w.launch.space.clone(),
        ScopeId::new("launch-t6")?,
        ThreadParent::Channel {
            scope: w.launch.scope.clone(),
            visibility: Visibility::Public,
        },
    );
    let auditor = AgentId::new("auditor")?;
    println!("  in thread launch-t6, dana: \"@auditor @assistant check the numbers.\"");
    let log = [MessageMeta::person(MessageId::new(1), w.dana.clone(), 40)
        .mentioning([auditor, w.assistant.clone()])];
    let mut router = w.router.clone();
    let routing = router.route(&TurnRequest {
        scope: &thread,
        roster: &w.roster,
        log: &log,
        trigger: MessageId::new(1),
        verdicts: &ListenVerdicts::new(),
    })?;
    print_routing(&routing);
    println!("  the guest narrows the audience, so both run on the thread's own lane");
    Ok(())
}

fn act_6_hop_limit(w: &mut World) -> Res<()> {
    println!("\n--- Act 6: the loop guard ---");
    println!("  #7 dana: \"@critic argue with @scribe about the headline.\"");
    let none = ListenVerdicts::new();
    let msg =
        MessageMeta::person(MessageId::new(7), w.dana.clone(), 48).mentioning([w.critic.clone()]);
    let mut routing = post(w, msg, &none)?;
    let (mut speaker, mut other) = (w.critic.clone(), w.scribe.clone());
    let mut next = 8;
    loop {
        let started = routing.started().next().cloned();
        let Some(Decision::Start { lane, slice, .. }) = started else {
            break;
        };
        w.router.finish_turn(&lane, TurnOutcome::Replied)?;
        let hop = slice.reply_hop();
        println!("  #{next} {speaker} (hop {hop}): \"@{other} I disagree.\"");
        let reply = MessageMeta::agent(MessageId::new(next), speaker.clone(), hop, 30)
            .mentioning([other.clone()]);
        routing = post(w, reply, &none)?;
        std::mem::swap(&mut speaker, &mut other);
        next += 1;
    }
    println!("  dana's next message refills the budget and resets the hop count");
    Ok(())
}

fn act_7_task_lane(w: &World) -> Res<()> {
    println!("\n--- Act 7: Task work runs on an isolated lane ---");
    let task = ScopeContext::task(
        w.launch.space.clone(),
        ScopeId::new("task-launch-note")?,
        Some(w.scribe.clone()),
    );
    let log = [MessageMeta::person(MessageId::new(1), w.dana.clone(), 30)];
    let mut router = w.router.clone();
    let routing = router.route(&TurnRequest {
        scope: &task,
        roster: &w.roster,
        log: &log,
        trigger: MessageId::new(1),
        verdicts: &ListenVerdicts::new(),
    })?;
    println!("  dana in the Task (owner: scribe, mention mode), no mention:");
    print_routing(&routing);
    Ok(())
}

fn act_8_elision(w: &World) -> Res<()> {
    println!("\n--- Act 8: a bounded delta slice ---");
    let log: Vec<MessageMeta> = (1..=45)
        .map(|id| MessageMeta::person(MessageId::new(id), w.dana.clone(), 200))
        .collect();
    let slice = build_delta_slice(
        &w.launch.scope,
        &log,
        &w.critic,
        None,
        MessageId::new(45),
        DeltaLimits::default(),
    )?;
    println!(
        "  45 unread messages of 200 chars; limit {MAX_DELTA_MESSAGES} messages / {} chars",
        DeltaLimits::default().max_chars
    );
    println!(
        "  kept {} messages (#{}..#{}), {} chars",
        slice.messages.len(),
        slice.messages.first().map_or(0, |m| m.get()),
        slice.through.get(),
        slice.chars
    );
    if let Some(elision) = slice.elided {
        println!("  {}", elision.line());
    }
    Ok(())
}
