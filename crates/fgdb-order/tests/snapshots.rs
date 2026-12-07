//! Snapshot transfer, publication and absolute-index recovery regressions.
//! This driver persists the candidate before releasing any output; its in-memory
//! disk is a fault-test fixture, not a production durability implementation.
use fgdb_order::{
    Configuration, Domain, Entry, Envelope, Error, Event, Limits, MemberId, Message, Output,
    PersistentState, Raft, Role, SnapshotCut,
};
use std::collections::{BTreeMap, VecDeque};

fn config() -> Configuration {
    Configuration::stable(Domain([1; 32]), [2; 32], (1..=3).map(MemberId), []).unwrap()
}

fn cut_for(configuration: &Configuration, index: u64, term: u64) -> SnapshotCut {
    SnapshotCut::from_authenticated_parts(configuration, [3; 32], [4; 32], [5; 32], index, term)
        .unwrap()
}

fn cut(index: u64, term: u64) -> SnapshotCut {
    cut_for(&config(), index, term)
}

fn publish(node: &mut Raft<u64>, event: Event<u64>) -> Output<u64> {
    let id = node.step(event).unwrap().id();
    node.persisted(id).unwrap()
}

fn message(from: u128, to: u128, message: Message<u64>) -> Event<u64> {
    Event::Receive(Envelope {
        domain: Domain([1; 32]),
        configuration: [2; 32],
        from: MemberId(from),
        to: MemberId(to),
        message,
    })
}

fn offer(node: &mut Raft<u64>, request: u64, snapshot: SnapshotCut) -> Output<u64> {
    let to = node.id().0;
    publish(
        node,
        message(
            1,
            to,
            Message::InstallSnapshot {
                term: 4,
                request,
                snapshot,
            },
        ),
    )
}

#[test]
fn compacted_one_member_can_sequence_far_beyond_its_log_capacity() {
    let configuration = Configuration::stable(Domain([1; 32]), [2; 32], [MemberId(1)], []).unwrap();
    let limits = Limits {
        max_log_entries: 4,
        max_append_entries: 2,
    };
    let mut node = Raft::new(MemberId(1), configuration.clone(), limits).unwrap();
    publish(&mut node, Event::ElectionTimeout);
    let mut previous = 1;
    for command in 1..=100 {
        if node.durable_state().unwrap().entries().len() == 4 {
            let snapshot = cut_for(&configuration, previous, 1);
            let pending = node.step(Event::Compact(snapshot.clone())).unwrap();
            assert!(pending.requires_write());
            let id = pending.id();
            let output = node.persisted(id).unwrap();
            assert!(output.installed_snapshot.is_none());
            assert!(output.committed.is_empty());
            assert!(node.durable_state().unwrap().entries().is_empty());
            let pending = node.step(Event::Compact(snapshot)).unwrap();
            assert!(!pending.requires_write());
            let id = pending.id();
            node.persisted(id).unwrap();
        }
        let output = publish(&mut node, Event::Propose(command));
        previous += 1;
        assert_eq!(output.committed.len(), 1);
        assert_eq!(output.committed[0].index, previous);
        assert_eq!(output.committed[0].entry.command, Some(command));
        assert!(node.durable_state().unwrap().entries().len() <= limits.max_log_entries);
    }
    let saved = node.durable_state().unwrap().clone();
    let base = saved.snapshot().unwrap().index();
    let mut recovered = Raft::recover(MemberId(1), saved, limits).unwrap();
    assert_eq!(
        recovered.committed_after(base - 1),
        Err(Error::SnapshotRequired)
    );
    assert_eq!(
        recovered
            .committed_after(base)
            .unwrap()
            .last()
            .unwrap()
            .index,
        101
    );
    publish(&mut recovered, Event::ElectionTimeout);
    assert_eq!(recovered.durable_state().unwrap().commit_index(), 102);
}

#[test]
fn recovery_checks_cut_configuration_term_prefix_and_absolute_overflow() {
    let snapshot = cut(10, 3);
    for (term, commit, entries) in [
        (2, 10, vec![]),
        (3, 9, vec![]),
        (3, 11, vec![]),
        (
            3,
            10,
            vec![Entry {
                term: 2,
                command: Some(7),
            }],
        ),
        (
            3,
            10,
            vec![Entry {
                term: 4,
                command: Some(7),
            }],
        ),
    ] {
        let state = PersistentState::from_authenticated_snapshot(
            config(),
            term,
            None,
            commit,
            snapshot.clone(),
            entries,
        );
        assert_eq!(
            Raft::recover(MemberId(2), state, Limits::default()).err(),
            Some(Error::InvalidRecoveryState)
        );
    }
    let other = Configuration::stable(Domain([1; 32]), [9; 32], (1..=3).map(MemberId), []).unwrap();
    let state =
        PersistentState::<u64>::from_authenticated_snapshot(other, 3, None, 10, snapshot, vec![]);
    assert_eq!(
        Raft::recover(MemberId(2), state, Limits::default()).err(),
        Some(Error::InvalidRecoveryState)
    );
    let state = PersistentState::from_authenticated_snapshot(
        config(),
        3,
        None,
        u64::MAX - 1,
        cut(u64::MAX - 1, 3),
        vec![Entry {
            term: 3,
            command: Some(1),
        }],
    );
    assert_eq!(
        Raft::recover(MemberId(2), state, Limits::default()).err(),
        Some(Error::InvalidRecoveryState)
    );
    for (index, term) in [(0, 1), (1, 0), (u64::MAX, 1)] {
        assert_eq!(
            SnapshotCut::from_authenticated_parts(
                &config(),
                [3; 32],
                [4; 32],
                [5; 32],
                index,
                term
            ),
            Err(Error::InvalidSnapshot)
        );
    }
}

#[test]
fn compact_refuses_uncommitted_wrong_term_and_regressing_cuts_without_mutation() {
    let state = PersistentState::from_authenticated_parts(
        config(),
        2,
        None,
        1,
        vec![
            Entry {
                term: 1,
                command: Some(1),
            },
            Entry {
                term: 2,
                command: Some(2),
            },
        ],
    );
    let mut node = Raft::recover(MemberId(2), state.clone(), Limits::default()).unwrap();
    for snapshot in [cut(2, 2), cut(1, 2), cut(3, 2)] {
        assert_eq!(
            node.step(Event::Compact(snapshot)).err(),
            Some(Error::InvalidSnapshot)
        );
        assert_eq!(node.durable_state().unwrap(), &state);
    }
    publish(&mut node, Event::Compact(cut(1, 1)));
    assert_eq!(node.committed_after(0), Err(Error::SnapshotRequired));
    assert_eq!(node.durable_state().unwrap().entries()[0].command, Some(2));
    let different =
        SnapshotCut::from_authenticated_parts(&config(), [8; 32], [4; 32], [5; 32], 1, 1).unwrap();
    assert_eq!(
        node.step(Event::Compact(different)).err(),
        Some(Error::InvalidSnapshot)
    );
}

#[test]
fn offered_snapshot_is_not_installed_until_completion_and_root_publication() {
    let mut node = Raft::<u64>::new(MemberId(2), config(), Limits::default()).unwrap();
    let output = offer(&mut node, 7, cut(100, 3));
    assert!(output.messages.is_empty());
    assert_eq!(node.durable_state().unwrap().commit_index(), 0);
    assert!(node.durable_state().unwrap().snapshot().is_none());
    let transfer = output.snapshot_transfers[0].clone();
    assert_eq!(transfer.source(), MemberId(1));
    assert_eq!(transfer.snapshot(), &cut(100, 3));
    let pending = node.step(Event::SnapshotReady(transfer.id())).unwrap();
    assert!(pending.requires_write());
    assert_eq!(pending.state().snapshot(), Some(&cut(100, 3)));
    assert_eq!(pending.state().commit_index(), 100);
    let id = pending.id();
    assert_eq!(node.committed_after(100), Err(Error::AwaitingDurability));
    let output = node.persisted(id).unwrap();
    assert_eq!(output.installed_snapshot, Some(cut(100, 3)));
    assert!(output.committed.is_empty());
    assert!(matches!(
        output.messages[0].message,
        Message::SnapshotInstalled {
            term: 4,
            request: 7
        }
    ));
    assert_eq!(node.committed_after(99), Err(Error::SnapshotRequired));
    assert!(node.committed_after(100).unwrap().is_empty());
    assert_eq!(
        node.step(Event::SnapshotReady(transfer.id())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
}

#[test]
fn failed_install_publication_releases_no_acknowledgment() {
    let mut node = Raft::<u64>::new(MemberId(2), config(), Limits::default()).unwrap();
    let transfer = offer(&mut node, 1, cut(10, 3)).snapshot_transfers.remove(0);
    let id = node.step(Event::SnapshotReady(transfer.id())).unwrap().id();
    node.publication_failed();
    assert_eq!(node.persisted(id), Err(Error::RecoveryRequired));
    assert_eq!(node.durable_state().err(), Some(Error::RecoveryRequired));
}

#[test]
fn duplicate_offers_reuse_transfer_but_cancel_and_newer_offer_fence_old_tokens() {
    let mut node = Raft::<u64>::new(MemberId(2), config(), Limits::default()).unwrap();
    let first = offer(&mut node, 1, cut(10, 3)).snapshot_transfers.remove(0);
    let duplicate = offer(&mut node, 1, cut(10, 3)).snapshot_transfers.remove(0);
    assert_eq!(first.id(), duplicate.id());
    let second = offer(&mut node, 2, cut(20, 3)).snapshot_transfers.remove(0);
    assert!(
        offer(&mut node, 1, cut(10, 3))
            .snapshot_transfers
            .is_empty()
    );
    assert_eq!(
        node.step(Event::SnapshotReady(first.id())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    let cancelled = publish(&mut node, Event::SnapshotFailed(second.id()));
    assert!(cancelled.messages.is_empty());
    let retry = offer(&mut node, 2, cut(20, 3)).snapshot_transfers.remove(0);
    assert_ne!(second.id(), retry.id());
    assert_eq!(
        node.step(Event::SnapshotReady(second.id())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    publish(&mut node, Event::SnapshotReady(retry.id()));
    assert_eq!(node.durable_state().unwrap().commit_index(), 20);
}

#[test]
fn transfer_tokens_cannot_cross_nodes_restarts_or_leader_terms() {
    let mut node = Raft::<u64>::new(MemberId(2), config(), Limits::default()).unwrap();
    let mut other = Raft::<u64>::new(MemberId(3), config(), Limits::default()).unwrap();
    let token = offer(&mut node, 1, cut(10, 3))
        .snapshot_transfers
        .remove(0)
        .id();
    offer(&mut other, 1, cut(10, 3));
    assert_eq!(
        other.step(Event::SnapshotReady(token.clone())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    let disk = node.durable_state().unwrap().clone();
    let mut restarted = Raft::recover(MemberId(2), disk, Limits::default()).unwrap();
    offer(&mut restarted, 1, cut(10, 3));
    assert_eq!(
        restarted.step(Event::SnapshotReady(token.clone())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    publish(
        &mut node,
        message(
            3,
            2,
            Message::RequestVote {
                term: 5,
                last_index: 0,
                last_term: 0,
            },
        ),
    );
    assert_eq!(
        node.step(Event::SnapshotReady(token)).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    assert_eq!(node.durable_state().unwrap().commit_index(), 0);
}

#[test]
fn matching_snapshot_keeps_suffix_but_mismatched_snapshot_discards_it() {
    for snapshot_term in [2, 3] {
        let state = PersistentState::from_authenticated_parts(
            config(),
            4,
            None,
            1,
            vec![
                Entry {
                    term: 1,
                    command: Some(1),
                },
                Entry {
                    term: 2,
                    command: Some(2),
                },
                Entry {
                    term: 4,
                    command: Some(3),
                },
            ],
        );
        let mut node = Raft::recover(MemberId(2), state, Limits::default()).unwrap();
        let transfer = offer(&mut node, 1, cut(2, snapshot_term))
            .snapshot_transfers
            .remove(0);
        publish(&mut node, Event::SnapshotReady(transfer.id()));
        let suffix = node.durable_state().unwrap().entries();
        assert_eq!(suffix.len(), usize::from(snapshot_term == 2));
        if snapshot_term == 2 {
            assert_eq!(suffix[0].command, Some(3));
            let output = publish(
                &mut node,
                message(
                    1,
                    2,
                    Message::Append {
                        term: 4,
                        request: 2,
                        prev_index: 3,
                        prev_term: 4,
                        entries: vec![],
                        leader_commit: 3,
                    },
                ),
            );
            assert_eq!(output.committed[0].index, 3);
            assert_eq!(output.committed[0].entry.command, Some(3));
        }
    }
}

#[test]
fn committed_progress_obsoletes_transfer_and_late_offer_cannot_roll_back() {
    let state = PersistentState::from_authenticated_parts(
        config(),
        4,
        None,
        1,
        vec![
            Entry {
                term: 3,
                command: Some(1),
            },
            Entry {
                term: 3,
                command: Some(2),
            },
        ],
    );
    let mut node = Raft::recover(MemberId(2), state, Limits::default()).unwrap();
    let transfer = offer(&mut node, 1, cut(2, 3)).snapshot_transfers.remove(0);
    publish(
        &mut node,
        message(
            1,
            2,
            Message::Append {
                term: 4,
                request: 2,
                prev_index: 2,
                prev_term: 3,
                entries: vec![],
                leader_commit: 2,
            },
        ),
    );
    assert_eq!(
        node.step(Event::SnapshotReady(transfer.id())).err(),
        Some(Error::StaleSnapshotTransfer)
    );
    let output = offer(&mut node, 1, cut(2, 3));
    assert!(output.snapshot_transfers.is_empty());
    assert!(output.installed_snapshot.is_none());
    assert!(node.durable_state().unwrap().snapshot().is_none());
    assert!(matches!(
        output.messages[0].message,
        Message::SnapshotInstalled { request: 1, .. }
    ));
    assert_eq!(
        node.step(message(
            1,
            2,
            Message::InstallSnapshot {
                term: 4,
                request: 3,
                snapshot: cut(2, 2),
            }
        ))
        .err(),
        Some(Error::SnapshotConflict)
    );
}

#[test]
fn distant_append_produces_conflict_instead_of_lifetime_capacity_error() {
    let mut node = Raft::<u64>::new(
        MemberId(2),
        config(),
        Limits {
            max_log_entries: 4,
            max_append_entries: 2,
        },
    )
    .unwrap();
    let output = publish(
        &mut node,
        message(
            1,
            2,
            Message::Append {
                term: 4,
                request: 1,
                prev_index: 1_000_000,
                prev_term: 3,
                entries: vec![],
                leader_commit: 1_000_000,
            },
        ),
    );
    assert!(matches!(
        output.messages[0].message,
        Message::Appended {
            success: false,
            conflict_next: 1,
            ..
        }
    ));
    assert_eq!(node.durable_state().unwrap().commit_index(), 0);
}

#[test]
fn large_absolute_indices_use_bounded_append_and_commit_offsets() {
    let base = 1_000_000;
    let state =
        PersistentState::from_authenticated_snapshot(config(), 4, None, base, cut(base, 3), vec![]);
    let mut node = Raft::recover(
        MemberId(2),
        state,
        Limits {
            max_log_entries: 2,
            max_append_entries: 2,
        },
    )
    .unwrap();
    let output = publish(
        &mut node,
        message(
            1,
            2,
            Message::Append {
                term: 4,
                request: 1,
                prev_index: base,
                prev_term: 3,
                entries: vec![
                    Entry {
                        term: 4,
                        command: Some(10),
                    },
                    Entry {
                        term: 4,
                        command: Some(20),
                    },
                ],
                leader_commit: base + 2,
            },
        ),
    );
    assert_eq!(
        output
            .committed
            .iter()
            .map(|item| item.index)
            .collect::<Vec<_>>(),
        vec![base + 1, base + 2]
    );
    let saved = node.durable_state().unwrap().clone();
    let pressure = publish(
        &mut node,
        message(
            1,
            2,
            Message::Append {
                term: 4,
                request: 2,
                prev_index: base + 2,
                prev_term: 4,
                entries: vec![Entry {
                    term: 4,
                    command: Some(30),
                }],
                leader_commit: base + 3,
            },
        ),
    );
    assert_eq!(pressure.requested_compaction_through, Some(base + 1));
    assert!(pressure.messages.is_empty());
    assert!(pressure.committed.is_empty());
    assert_eq!(node.durable_state().unwrap(), &saved);
}

#[test]
fn three_member_catchup_survives_lost_install_ack_and_restart() {
    let limits = Limits {
        max_log_entries: 16,
        max_append_entries: 2,
    };
    let initial =
        PersistentState::from_authenticated_snapshot(config(), 3, None, 100, cut(100, 3), vec![]);
    let mut nodes = BTreeMap::from([
        (
            MemberId(1),
            Raft::recover(MemberId(1), initial, limits).unwrap(),
        ),
        (
            MemberId(2),
            Raft::new(MemberId(2), config(), limits).unwrap(),
        ),
        (
            MemberId(3),
            Raft::new(MemberId(3), config(), limits).unwrap(),
        ),
    ]);
    let mut disk = BTreeMap::new();
    let mut queue = VecDeque::from([(MemberId(1), Event::ElectionTimeout)]);
    let mut transfers = 0;
    let mut lost_ack = false;
    for round in 0..=6 {
        let mut budget = 1000;
        while let Some((member, event)) = queue.pop_front() {
            assert!(budget > 0, "snapshot catch-up did not quiesce");
            budget -= 1;
            let node = nodes.get_mut(&member).unwrap();
            let pending = node.step(event).unwrap();
            disk.insert(member, pending.state().clone());
            let id = pending.id();
            let output = node.persisted(id).unwrap();
            for transfer in output.snapshot_transfers {
                transfers += 1;
                queue.push_back((member, Event::SnapshotReady(transfer.id())));
            }
            if member == MemberId(2) && output.installed_snapshot.is_some() && !lost_ack {
                // Crash after installation publication but before its reply.
                *node = Raft::recover(member, disk[&member].clone(), limits).unwrap();
                lost_ack = true;
                continue;
            }
            for envelope in output.messages {
                queue.push_back((envelope.to, Event::Receive(envelope)));
            }
        }
        assert_eq!(nodes[&MemberId(1)].role().unwrap(), Role::Leader);
        if round < 5 {
            queue.push_back((MemberId(1), Event::Propose(10 + round)));
        } else if round == 5 {
            queue.push_back((MemberId(1), Event::Heartbeat));
        }
    }
    assert!(lost_ack);
    assert_eq!(
        transfers, 2,
        "a durable installed cut must not be downloaded twice"
    );
    for state in disk.values() {
        assert_eq!(state.snapshot(), Some(&cut(100, 3)));
        assert_eq!(state.commit_index(), 106);
        assert_eq!(state.entries().len(), 6);
        assert_eq!(
            state.entries()[0],
            Entry {
                term: 4,
                command: None
            }
        );
        assert_eq!(state.entries()[5].command, Some(14));
    }
}

#[test]
fn capacity_limited_follower_publishes_only_matching_prefix_then_retries_after_restart() {
    let limits = Limits {
        max_log_entries: 2,
        max_append_entries: 2,
    };
    let before = PersistentState::from_authenticated_parts(
        config(),
        1,
        Some(MemberId(2)),
        0,
        vec![Entry {
            term: 1,
            command: Some(11),
        }],
    );
    let mut node = Raft::recover(MemberId(2), before, limits).unwrap();
    let append = || {
        message(
            1,
            2,
            Message::Append {
                term: 2,
                request: 70,
                prev_index: 1,
                prev_term: 1,
                entries: vec![
                    Entry {
                        term: 2,
                        command: Some(22),
                    },
                    Entry {
                        term: 2,
                        command: Some(33),
                    },
                ],
                leader_commit: 3,
            },
        )
    };

    let pending = node.step(append()).unwrap();
    assert!(pending.requires_write());
    let saved = pending.state().clone();
    assert_eq!(
        (saved.term(), saved.voted_for(), saved.commit_index()),
        (2, None, 2)
    );
    assert_eq!(saved.entries().len(), 2);
    let token = pending.id();
    let first = node.persisted(token).unwrap();
    assert_eq!(first.requested_compaction_through, Some(1));
    assert!(matches!(
        first.messages.as_slice(),
        [Envelope {
            message: Message::AppendedPrefix {
                term: 2,
                request: 70,
                through: 2
            },
            ..
        }]
    ));
    assert_eq!(
        first
            .committed
            .iter()
            .map(|c| c.entry.command)
            .collect::<Vec<_>>(),
        [Some(11), Some(22)]
    );

    // Reopen exactly the state the operation could have durably published
    // before a crash. Retrying a full request never produces a false ack.
    let mut node = Raft::recover(MemberId(2), saved, limits).unwrap();
    let retry = node.step(append()).unwrap();
    assert!(!retry.requires_write());
    let token = retry.id();
    let retry = node.persisted(token).unwrap();
    assert_eq!(retry.requested_compaction_through, Some(1));
    assert_eq!(retry.messages, first.messages);
    assert!(retry.committed.is_empty());

    publish(&mut node, Event::Compact(cut(1, 1)));
    let complete = publish(&mut node, append());
    assert_eq!(complete.requested_compaction_through, None);
    assert_eq!(complete.committed.len(), 1);
    assert_eq!(
        (
            complete.committed[0].index,
            complete.committed[0].entry.command
        ),
        (3, Some(33))
    );
    assert!(matches!(
        complete.messages.as_slice(),
        [Envelope {
            message: Message::Appended {
                term: 2,
                request: 70,
                success: true,
                ..
            },
            ..
        }]
    ));
    assert_eq!(node.durable_state().unwrap().entries().len(), 2);
}

#[test]
fn higher_term_append_demotes_a_full_leader_before_it_can_serve_again() {
    let limits = Limits {
        max_log_entries: 1,
        max_append_entries: 1,
    };
    let mut node = Raft::<u64>::new(MemberId(2), config(), limits).unwrap();
    publish(&mut node, Event::ElectionTimeout);
    let election = publish(
        &mut node,
        message(
            1,
            2,
            Message::Vote {
                term: 1,
                granted: true,
            },
        ),
    );
    assert_eq!(election.role, fgdb_order::Role::Leader);

    let incoming = message(
        1,
        2,
        Message::Append {
            term: 2,
            request: 100,
            prev_index: 1,
            prev_term: 1,
            entries: vec![Entry {
                term: 2,
                command: Some(123),
            }],
            leader_commit: 2,
        },
    );
    let pending = node.step(incoming).unwrap();
    assert!(pending.requires_write());
    assert_eq!(pending.state().term(), 2);
    assert_eq!(pending.state().commit_index(), 1);
    let token = pending.id();
    let outcome = node.persisted(token).unwrap();
    assert_eq!(outcome.role, fgdb_order::Role::Follower);
    assert_eq!(outcome.leader, Some(MemberId(1)));
    assert!(outcome.reset_election_timer);
    assert_eq!(outcome.requested_compaction_through, Some(1));
    assert!(outcome.messages.is_empty());
    assert!(matches!(
        node.step(Event::Propose(1)),
        Err(Error::NotLeader)
    ));
}

#[test]
fn verified_compaction_after_election_unblocks_reads_without_a_client_write() {
    let configuration = Configuration::stable(Domain([1; 32]), [2; 32], [MemberId(1)], []).unwrap();
    let limits = Limits {
        max_log_entries: 2,
        max_append_entries: 1,
    };
    let state = PersistentState::from_authenticated_parts(
        configuration.clone(),
        1,
        None,
        1,
        vec![
            Entry {
                term: 1,
                command: Some(11),
            },
            Entry {
                term: 1,
                command: Some(22),
            },
        ],
    );
    let mut node = Raft::recover(MemberId(1), state, limits).unwrap();
    let election = publish(&mut node, Event::ElectionTimeout);
    assert_eq!(election.requested_compaction_through, Some(1));
    assert!(matches!(
        node.begin_read_index(),
        Err(fgdb_order::ReadIndexError::CurrentTermNotCommitted)
    ));
    assert!(matches!(
        node.step(Event::IncreaseLogCapacity(1)),
        Err(Error::InvalidLimits)
    ));
    let snapshot = cut_for(&configuration, 1, 1);
    let pending = node.step(Event::Compact(snapshot.clone())).unwrap();
    assert!(pending.requires_write());
    let token = pending.id();
    let committed = node.persisted(token).unwrap();
    assert_eq!(
        committed
            .committed
            .iter()
            .map(|entry| (entry.index, entry.entry.command))
            .collect::<Vec<_>>(),
        [(2, Some(22)), (3, None)]
    );
    let mut round = node.begin_read_index().unwrap();
    assert_eq!(round.try_complete(&node).unwrap().unwrap().index(), 3);
    // Replayed admin calls and the normal heartbeat never append another fence.
    for event in [
        Event::Compact(snapshot),
        Event::IncreaseLogCapacity(2),
        Event::Heartbeat,
    ] {
        let pending = node.step(event).unwrap();
        assert!(!pending.requires_write());
        let token = pending.id();
        assert!(node.persisted(token).unwrap().committed.is_empty());
    }
}

#[test]
fn growing_a_full_leader_during_handoff_keeps_the_frozen_log_endpoint() {
    let state = PersistentState::from_authenticated_parts(
        config(),
        1,
        None,
        0,
        vec![Entry {
            term: 1,
            command: Some(17),
        }],
    );
    let limits = Limits {
        max_log_entries: 1,
        max_append_entries: 1,
    };
    let mut node = Raft::recover(MemberId(1), state, limits).unwrap();
    publish(&mut node, Event::ElectionTimeout);
    publish(
        &mut node,
        message(
            2,
            1,
            Message::Vote {
                term: 2,
                granted: true,
            },
        ),
    );
    publish(&mut node, Event::TransferLeadership(MemberId(2)));
    let handoff = node.leadership_transfer().unwrap().unwrap().id();
    publish(&mut node, Event::IncreaseLogCapacity(2));
    publish(&mut node, Event::Heartbeat);
    assert_eq!(node.durable_state().unwrap().entries().len(), 1);
    publish(&mut node, Event::AbortLeadershipTransfer(handoff));
    let append = node.step(Event::Heartbeat).unwrap();
    assert!(append.requires_write());
    assert_eq!(
        append.state().entries(),
        [
            Entry {
                term: 1,
                command: Some(17)
            },
            Entry {
                term: 2,
                command: None
            }
        ]
    );
    assert_eq!(append.state().commit_index(), 0);
    let token = append.id();
    node.persisted(token).unwrap();
}

#[test]
fn recovery_pages_borrow_the_retained_commands_without_cloning_the_suffix() {
    use core::cell::Cell;
    use core::num::NonZeroUsize;
    use std::rc::Rc;

    #[derive(Debug, PartialEq, Eq)]
    struct Tracked {
        value: u64,
        clones: Rc<Cell<usize>>,
    }
    impl Clone for Tracked {
        fn clone(&self) -> Self {
            self.clones.set(self.clones.get() + 1);
            Self {
                value: self.value,
                clones: Rc::clone(&self.clones),
            }
        }
    }

    let clones = Rc::new(Cell::new(0));
    let base = u64::MAX - 9000;
    let entries = (1..=8193)
        .map(|value| Entry {
            term: 3,
            command: (value != 2).then(|| Tracked {
                value,
                clones: Rc::clone(&clones),
            }),
        })
        .collect();
    // Last entry is retained but uncommitted.
    let through = base + 8192;
    let state = PersistentState::from_authenticated_snapshot(
        config(), 3, None, through, cut(base, 3), entries,
    );
    let node = Raft::recover(MemberId(1), state, Limits::default()).unwrap();
    let three = NonZeroUsize::new(3).unwrap();
    let mut applied = base;
    while applied < through {
        let page = node.committed_page(applied, through, three).unwrap();
        assert_eq!(page.len() as u64, (through - applied).min(3));
        for (index, entry) in page {
            assert_eq!(index, applied + 1);
            let ordinal = index - base;
            assert_eq!(entry.command.as_ref().map(|c| c.value), (ordinal != 2).then_some(ordinal));
            applied = index;
        }
    }
    assert_eq!(clones.get(), 0);
    assert_eq!(node.committed_page(through, through, three).unwrap().len(), 0);
    assert!(matches!(node.committed_page(base, through + 1, three), Err(Error::InvalidRecoveryState)));
    assert!(matches!(node.committed_page(through, base, three), Err(Error::InvalidRecoveryState)));
    assert!(matches!(node.committed_page(base - 1, through, three), Err(Error::SnapshotRequired)));
    assert_eq!(node.committed_after(base).unwrap().len(), 8192);
    assert_eq!(clones.get(), 8191);
}

#[test]
fn replay_resumes_at_the_same_cut_across_new_commits_restart_and_compaction() {
    use core::num::NonZeroUsize;

    let config = Configuration::stable(Domain([1; 32]), [2; 32], [MemberId(1)], []).unwrap();
    let mut node = Raft::new(MemberId(1), config.clone(), Limits::default()).unwrap();
    publish(&mut node, Event::ElectionTimeout);
    publish(&mut node, Event::ProposeBatch(vec![11, 22, 33]));
    let through = node.durable_state().unwrap().commit_index();
    let two = NonZeroUsize::new(2).unwrap();
    // Only the no-op was durably applied before the interruption.
    assert_eq!(node.committed_page(0, through, two).unwrap().next().unwrap().0, 1);
    let pending = node.step(Event::Propose(44)).unwrap().id();
    assert!(matches!(node.committed_page(1, through, two), Err(Error::AwaitingDurability)));
    node.persisted(pending).unwrap();
    assert!(node.durable_state().unwrap().commit_index() > through);
    let saved = node.durable_state().unwrap().clone();
    let mut recovered = Raft::recover(MemberId(1), saved, Limits::default()).unwrap();
    let rows = |node: &Raft<u64>, after| {
        node.committed_page(after, through, two).unwrap()
            .map(|(index, entry)| (index, entry.command)).collect::<Vec<_>>()
    };
    assert_eq!(rows(&recovered, 1), [(2, Some(11)), (3, Some(22))]);
    publish(&mut recovered, Event::Compact(cut_for(&config, 3, 1)));
    assert!(matches!(recovered.committed_page(2, through, two), Err(Error::SnapshotRequired)));
    assert_eq!(rows(&recovered, 3), [(4, Some(33))]);
    assert!(rows(&recovered, through).is_empty());
    recovered.publication_failed();
    assert!(matches!(recovered.committed_page(3, through, two), Err(Error::RecoveryRequired)));
}

#[test]
fn divergent_newer_terms_are_skipped_in_one_rejected_append() {
    let base = 1_u64 << 42;
    let limits = Limits {
        max_log_entries: 64,
        max_append_entries: 8,
    };
    for follower_len in [32, 15] {
        let recover = |member: u128, end: u64| {
            let entries = (1..=end)
                .map(|i| {
                    let diverged = member == 2 && i > 2;
                    Entry {
                        term: if diverged { i - 1 } else { 1 },
                        command: Some(if diverged { 1000 + i } else { i }),
                    }
                })
                .collect();
            let state = PersistentState::from_authenticated_snapshot(
                config(),
                80,
                None,
                base + 2,
                cut(base, 1),
                entries,
            );
            Raft::recover(MemberId(member), state, limits).unwrap()
        };
        let mut leader = recover(1, 32);
        let mut follower = recover(2, follower_len);
        publish(&mut leader, Event::ElectionTimeout);
        let election = publish(
            &mut leader,
            message(
                3,
                1,
                Message::Vote {
                    term: 81,
                    granted: true,
                },
            ),
        );
        assert_eq!(leader.role(), Ok(Role::Leader));
        let mut queue: VecDeque<_> = election.messages.into();
        let mut rejected = Vec::new();
        let mut delivered = 0;
        while let Some(envelope) = queue.pop_front() {
            if envelope.to == MemberId(3) {
                continue;
            }
            delivered += 1;
            assert!(delivered < 200, "replication failed to converge");
            if let Message::Appended {
                success: false,
                conflict_next,
                ..
            } = &envelope.message
            {
                rejected.push(*conflict_next);
            }
            let receiver = if envelope.to == MemberId(1) {
                &mut leader
            } else {
                &mut follower
            };
            queue.extend(publish(receiver, Event::Receive(envelope)).messages);
        }
        let committed = leader.durable_state().unwrap();
        let replicated = follower.durable_state().unwrap();
        assert_eq!(committed.commit_index(), base + 33);
        assert_eq!(replicated.commit_index(), committed.commit_index());
        assert_eq!(replicated.snapshot(), Some(&cut(base, 1)));
        assert_eq!(replicated.entries(), committed.entries());
        assert_eq!(rejected, vec![base + 3]);
    }
}

#[test]
fn conflict_probes_preserve_older_term_runs_and_snapshot_boundaries() {
    let base = 1_u64 << 42;
    let entries = [1, 2, 2, 4, 4, 6].map(|term| Entry {
        term,
        command: None,
    });
    let saved = PersistentState::from_authenticated_snapshot(
        config(),
        8,
        None,
        base + 1,
        cut(base, 1),
        entries.to_vec(),
    );
    for (prev_index, prev_term, hint) in [
        (base - 1, 1, base + 1),
        (base, 2, base),
        (base + 3, 3, base + 2),
        (base + 5, 2, base + 4),
        (base + 10, 2, base + 4),
        (base + 10, 8, base + 7),
    ] {
        let mut follower = Raft::recover(MemberId(2), saved.clone(), Limits::default()).unwrap();
        let output = publish(
            &mut follower,
            message(
                1,
                2,
                Message::Append {
                    term: 8,
                    request: 17,
                    prev_index,
                    prev_term,
                    entries: vec![],
                    leader_commit: base + 1,
                },
            ),
        );
        assert!(matches!(output.messages.as_slice(), [Envelope {
            message: Message::Appended { success: false, conflict_next, .. }, ..
        }] if *conflict_next == hint));
        assert_eq!(follower.durable_state().unwrap(), &saved);
    }
}
