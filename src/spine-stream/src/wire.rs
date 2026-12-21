//! Native `spine-wire` stream bridge connecting `spine-stream` backpressure,
//! priority scheduling, cooperative cancellation, and offset resumption to
//! `spine-protocol` `STREAM_START` / `STREAM_TOKEN` / `STREAM_END` /
//! `STREAM_CANCEL` frames (`docs/spec/01-session.md`, `docs/spec/00-wire.md`).

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use spine_protocol::agentic::{
    StreamCancel, StreamData, StreamEnd, StreamEndReason, StreamStart, StreamToken, StreamUsage,
};
use spine_protocol::cbor;
use spine_protocol::frame::{Frame, FrameType};

use crate::flow::{FlowConfig, FlowController};
use crate::{StreamError, StreamResult};

/// Resumption cursor for a native stream, allowing a reconnecting consumer to
/// resume from an exact monotonic sequence number and cumulative byte offset
/// without re-receiving already-delivered chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamResumeToken {
    /// Native wire request id identifying the stream.
    pub request_id: u64,
    /// Next `StreamToken::seq` the consumer expects.
    pub next_seq: u64,
    /// Cumulative payload bytes delivered before `next_seq`.
    pub byte_offset: u64,
}

#[derive(Debug)]
struct ActiveStream {
    priority: u8,
    next_seq: u64,
    delivered_bytes: u64,
    cancelled: bool,
    cancel_reason: Option<String>,
    pending: VecDeque<(StreamData, Option<StreamUsage>)>,
}

/// Multiplexed controller bridging `spine-stream`'s windowed [`FlowController`]
/// and priority scheduling onto native `spine-wire` `STREAM_*` frames.
///
/// Enforces:
/// - **Windowed credit backpressure**: outbound tokens are held in per-stream
///   queues when the peer's receive window is exhausted, and drained in
///   priority order as credits arrive via [`Self::grant_credit`].
/// - **Priority scheduling**: lower priority value (`0` = highest) is drained
///   before lower-priority streams; ties break by lowest `request_id` (FIFO).
/// - **Strict sequence monotonicity**: each emitted [`StreamToken`] receives
///   `seq = 0, 1, 2, ...` (or resumes cleanly from a [`StreamResumeToken`]).
/// - **Cooperative cancellation**: [`Self::cancel`] clears queued tokens and
///   emits a terminal `STREAM_END` frame with [`StreamEndReason::Cancelled`].
pub struct NativeStreamController {
    flow: FlowController,
    streams: HashMap<u64, ActiveStream>,
    max_queued_per_stream: usize,
}

impl NativeStreamController {
    /// Create a controller with a peer receive window of `window_bytes` and
    /// bounded per-stream queue depth.
    pub fn new(window_bytes: usize, max_queued_per_stream: usize) -> Self {
        let win = u32::try_from(window_bytes.max(1)).unwrap_or(u32::MAX);
        let cfg = FlowConfig {
            initial_window: win,
            min_window: 1,
            max_window: win,
            initial_ssthresh: win,
            slow_start_enabled: false,
            ..FlowConfig::default()
        };
        Self {
            flow: FlowController::new(cfg),
            streams: HashMap::new(),
            max_queued_per_stream: max_queued_per_stream.max(1),
        }
    }

    /// Open a new native stream with `priority` (`0` = highest) and encode its
    /// `STREAM_START` frame.
    pub fn open_stream(
        &mut self,
        request_id: u64,
        priority: u8,
        start: &StreamStart,
    ) -> StreamResult<Frame> {
        if self.streams.contains_key(&request_id) {
            return Err(StreamError::Protocol(format!(
                "stream {request_id} is already open"
            )));
        }
        let body =
            cbor::to_vec(start).map_err(|e| StreamError::SerializationError(e.to_string()))?;
        self.streams.insert(
            request_id,
            ActiveStream {
                priority,
                next_seq: 0,
                delivered_bytes: 0,
                cancelled: false,
                cancel_reason: None,
                pending: VecDeque::new(),
            },
        );
        Ok(Frame {
            frame_type: FrameType::StreamStart,
            request_id,
            body,
        })
    }

    /// Resume a stream from a prior [`StreamResumeToken`] so subsequent chunks
    /// continue at `token.next_seq` and `token.byte_offset` without duplicating
    /// already-acknowledged output.
    pub fn resume_stream(
        &mut self,
        token: &StreamResumeToken,
        priority: u8,
        start: &StreamStart,
    ) -> StreamResult<Frame> {
        let frame = self.open_stream(token.request_id, priority, start)?;
        if let Some(s) = self.streams.get_mut(&token.request_id) {
            s.next_seq = token.next_seq;
            s.delivered_bytes = token.byte_offset;
        }
        Ok(frame)
    }

    /// Enqueue a payload chunk on `request_id`. Returns
    /// [`StreamError::BackpressureLimitReached`] if the stream's bounded queue
    /// is full, or [`StreamError::Closed`] if the stream was cancelled.
    pub fn enqueue_token(
        &mut self,
        request_id: u64,
        data: StreamData,
        usage: Option<StreamUsage>,
    ) -> StreamResult<()> {
        let stream = self
            .streams
            .get_mut(&request_id)
            .ok_or_else(|| StreamError::Protocol(format!("unknown stream {request_id}")))?;
        if stream.cancelled {
            return Err(StreamError::Closed);
        }
        if stream.pending.len() >= self.max_queued_per_stream {
            return Err(StreamError::BackpressureLimitReached);
        }
        stream.pending.push_back((data, usage));
        Ok(())
    }

    /// Drain the highest-priority stream token that fits within the remaining
    /// [`FlowController`] send window, returning a ready-to-send `STREAM_TOKEN`
    /// frame (or `Ok(None)` when stalled on backpressure or empty).
    pub fn poll_next_frame(&mut self) -> StreamResult<Option<Frame>> {
        let mut candidates: Vec<(u8, u64)> = self
            .streams
            .iter()
            .filter(|(_, s)| !s.cancelled && !s.pending.is_empty())
            .map(|(id, s)| (s.priority, *id))
            .collect();
        candidates.sort_unstable();

        for (_prio, req_id) in candidates {
            let needed = {
                let s = &self.streams[&req_id];
                let (data, _) = s.pending.front().expect("checked non-empty");
                stream_data_len(data).max(1) as u64
            };
            if self.flow.available() < needed {
                continue;
            }
            if !self.flow.try_acquire(needed) {
                continue;
            }
            let s = self.streams.get_mut(&req_id).expect("present");
            let (data, usage) = s.pending.pop_front().expect("checked non-empty");
            let seq = s.next_seq;
            s.next_seq = s
                .next_seq
                .checked_add(1)
                .ok_or_else(|| StreamError::Protocol("stream sequence overflow".into()))?;
            s.delivered_bytes = s
                .delivered_bytes
                .saturating_add(stream_data_len(&data) as u64);

            let token = StreamToken { seq, data, usage };
            let body =
                cbor::to_vec(&token).map_err(|e| StreamError::SerializationError(e.to_string()))?;
            return Ok(Some(Frame {
                frame_type: FrameType::StreamToken,
                request_id: req_id,
                body,
            }));
        }
        Ok(None)
    }

    /// Replenish flow-control window credit after the peer consumes `bytes`.
    pub fn grant_credit(&self, bytes: usize) {
        self.flow.release(bytes as u64);
    }

    /// Remaining available window bytes before backpressure stalls output.
    pub fn available_window(&self) -> usize {
        self.flow.available() as usize
    }

    /// Apply a received `STREAM_CANCEL` frame to `request_id`, clearing queued
    /// tokens and producing the terminal `STREAM_END` frame with
    /// [`StreamEndReason::Cancelled`].
    pub fn cancel(&mut self, request_id: u64, cancel: &StreamCancel) -> StreamResult<Frame> {
        let mut stream = self
            .streams
            .remove(&request_id)
            .ok_or_else(|| StreamError::Protocol(format!("unknown stream {request_id}")))?;
        stream.cancelled = true;
        stream.cancel_reason = cancel.reason.clone();
        stream.pending.clear();

        let end = StreamEnd {
            reason: StreamEndReason::Cancelled,
            usage: None,
        };
        let body =
            cbor::to_vec(&end).map_err(|e| StreamError::SerializationError(e.to_string()))?;
        Ok(Frame {
            frame_type: FrameType::StreamEnd,
            request_id,
            body,
        })
    }

    /// Finish a stream cleanly with `reason` and return its `STREAM_END` frame.
    pub fn finish_stream(
        &mut self,
        request_id: u64,
        reason: StreamEndReason,
        usage: Option<StreamUsage>,
    ) -> StreamResult<Frame> {
        self.streams
            .remove(&request_id)
            .ok_or_else(|| StreamError::Protocol(format!("unknown stream {request_id}")))?;
        let end = StreamEnd { reason, usage };
        let body =
            cbor::to_vec(&end).map_err(|e| StreamError::SerializationError(e.to_string()))?;
        Ok(Frame {
            frame_type: FrameType::StreamEnd,
            request_id,
            body,
        })
    }

    /// Capture a [`StreamResumeToken`] for an active stream so a reconnecting
    /// client can continue seamlessly from the exact sequence and byte offset.
    pub fn resume_token(&self, request_id: u64) -> Option<StreamResumeToken> {
        self.streams.get(&request_id).map(|s| StreamResumeToken {
            request_id,
            next_seq: s.next_seq,
            byte_offset: s.delivered_bytes,
        })
    }

    /// Number of currently active streams.
    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }
}

fn stream_data_len(data: &StreamData) -> usize {
    match data {
        StreamData::Text(s) => s.len(),
        StreamData::Bytes(b) => b.len(),
        StreamData::ToolCall(tc) => tc.name.len() + tc.args.to_string().len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_protocol::agentic::StreamRole;

    fn sample_start() -> StreamStart {
        StreamStart {
            role: StreamRole::Assistant,
            model: "spine-test-model".into(),
            trace: None,
            decode_hints: None,
        }
    }

    #[test]
    fn backpressure_stalls_when_window_exhausted_and_resumes_on_credit() {
        let mut ctrl = NativeStreamController::new(10, 8);
        let start = ctrl.open_stream(1, 1, &sample_start()).unwrap();
        assert_eq!(start.frame_type, FrameType::StreamStart);

        ctrl.enqueue_token(1, StreamData::Text("123456".into()), None)
            .unwrap();
        ctrl.enqueue_token(1, StreamData::Text("789012".into()), None)
            .unwrap();

        // First 6-byte chunk fits in 10-byte window.
        let f0 = ctrl.poll_next_frame().unwrap().expect("frame 0");
        let t0: StreamToken = cbor::from_slice(&f0.body).unwrap();
        assert_eq!(t0.seq, 0);
        assert_eq!(ctrl.available_window(), 4);

        // Second 6-byte chunk stalls under backpressure (only 4 bytes left).
        assert!(ctrl.poll_next_frame().unwrap().is_none());

        // Granting 6 bytes of credit unblocks chunk 1 with seq=1.
        ctrl.grant_credit(6);
        let f1 = ctrl.poll_next_frame().unwrap().expect("frame 1");
        let t1: StreamToken = cbor::from_slice(&f1.body).unwrap();
        assert_eq!(t1.seq, 1);
    }

    #[test]
    fn priority_scheduling_drains_urgent_stream_before_bulk_stream() {
        let mut ctrl = NativeStreamController::new(1024, 8);
        ctrl.open_stream(10, 5, &sample_start()).unwrap();
        ctrl.open_stream(11, 0, &sample_start()).unwrap();

        ctrl.enqueue_token(10, StreamData::Text("bulk".into()), None)
            .unwrap();
        ctrl.enqueue_token(11, StreamData::Text("urgent".into()), None)
            .unwrap();

        let first = ctrl.poll_next_frame().unwrap().unwrap();
        assert_eq!(first.request_id, 11);
        let second = ctrl.poll_next_frame().unwrap().unwrap();
        assert_eq!(second.request_id, 10);
    }

    #[test]
    fn cancel_emits_cancelled_stream_end_and_drops_queued_tokens() {
        let mut ctrl = NativeStreamController::new(1024, 8);
        ctrl.open_stream(42, 1, &sample_start()).unwrap();
        ctrl.enqueue_token(42, StreamData::Text("pending".into()), None)
            .unwrap();

        let end_frame = ctrl
            .cancel(
                42,
                &StreamCancel {
                    reason: Some("consumer cancelled".into()),
                },
            )
            .unwrap();
        assert_eq!(end_frame.frame_type, FrameType::StreamEnd);
        assert_eq!(end_frame.request_id, 42);
        let end: StreamEnd = cbor::from_slice(&end_frame.body).unwrap();
        assert_eq!(end.reason, StreamEndReason::Cancelled);
        assert_eq!(ctrl.active_streams(), 0);
        assert!(ctrl.poll_next_frame().unwrap().is_none());
    }

    #[test]
    fn resume_token_continues_exact_sequence_and_byte_offset_after_reconnect() {
        let mut ctrl = NativeStreamController::new(1024, 8);
        ctrl.open_stream(7, 2, &sample_start()).unwrap();
        ctrl.enqueue_token(7, StreamData::Bytes(vec![1, 2, 3, 4]), None)
            .unwrap();
        ctrl.enqueue_token(7, StreamData::Bytes(vec![5, 6]), None)
            .unwrap();
        let _ = ctrl.poll_next_frame().unwrap().unwrap();
        let _ = ctrl.poll_next_frame().unwrap().unwrap();

        let resume = ctrl.resume_token(7).expect("resume token");
        assert_eq!(
            resume,
            StreamResumeToken {
                request_id: 7,
                next_seq: 2,
                byte_offset: 6,
            }
        );

        // Fresh controller after reconnect resumes seamlessly at seq=2, offset=6.
        let mut reconnected = NativeStreamController::new(1024, 8);
        reconnected
            .resume_stream(&resume, 2, &sample_start())
            .unwrap();
        reconnected
            .enqueue_token(7, StreamData::Bytes(vec![7, 8, 9]), None)
            .unwrap();
        let f2 = reconnected.poll_next_frame().unwrap().unwrap();
        let t2: StreamToken = cbor::from_slice(&f2.body).unwrap();
        assert_eq!(t2.seq, 2);
        assert_eq!(
            reconnected.resume_token(7).unwrap(),
            StreamResumeToken {
                request_id: 7,
                next_seq: 3,
                byte_offset: 9,
            }
        );
    }

    #[tokio::test]
    async fn live_socket_stream_backpressure_priority_cancel_and_endpoint_migration() {
        use spine_protocol::frame::{read_frame, write_frame, MAX_FRAME};
        use tokio::net::{TcpListener, TcpStream};

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        assert_ne!(addr_a, addr_b);

        // Endpoint A: enforces 8-byte window backpressure + priority preemption,
        // sends seq 0 & 1 on stream 10 before the client drops the connection.
        let server_a = tokio::spawn(async move {
            let (mut sock, _) = listener_a.accept().await.unwrap();
            let mut ctrl = NativeStreamController::new(8, 8);
            let s10 = ctrl.open_stream(10, 5, &sample_start()).unwrap();
            let s11 = ctrl.open_stream(11, 0, &sample_start()).unwrap();
            write_frame(&mut sock, &s10, MAX_FRAME, false)
                .await
                .unwrap();
            write_frame(&mut sock, &s11, MAX_FRAME, false)
                .await
                .unwrap();

            ctrl.enqueue_token(10, StreamData::Text("bulk-0".into()), None)
                .unwrap();
            ctrl.enqueue_token(10, StreamData::Text("bulk-1".into()), None)
                .unwrap();
            ctrl.enqueue_token(11, StreamData::Text("urgent".into()), None)
                .unwrap();

            // Priority 0 (stream 11, 6 B) drains first, leaving 2 B window.
            let f_urgent = ctrl.poll_next_frame().unwrap().unwrap();
            assert_eq!(f_urgent.request_id, 11);
            write_frame(&mut sock, &f_urgent, MAX_FRAME, false)
                .await
                .unwrap();

            // Stream 10 ("bulk-0", 6 B) is stalled by flow-control backpressure.
            assert!(ctrl.poll_next_frame().unwrap().is_none());

            // Credit replenished one chunk at a time (window capped at 8 B).
            ctrl.grant_credit(6);
            let f0 = ctrl.poll_next_frame().unwrap().unwrap();
            assert!(ctrl.poll_next_frame().unwrap().is_none());
            ctrl.grant_credit(6);
            let f1 = ctrl.poll_next_frame().unwrap().unwrap();
            write_frame(&mut sock, &f0, MAX_FRAME, false).await.unwrap();
            write_frame(&mut sock, &f1, MAX_FRAME, false).await.unwrap();
        });

        let mut client_a = TcpStream::connect(addr_a).await.unwrap();
        let _start10 = read_frame(&mut client_a, MAX_FRAME).await.unwrap().unwrap();
        let _start11 = read_frame(&mut client_a, MAX_FRAME).await.unwrap().unwrap();

        let first = read_frame(&mut client_a, MAX_FRAME).await.unwrap().unwrap();
        assert_eq!(first.request_id, 11);

        let mut delivered_bytes = 0u64;
        let mut next_seq = 0u64;
        for expected in ["bulk-0", "bulk-1"] {
            let f = read_frame(&mut client_a, MAX_FRAME).await.unwrap().unwrap();
            assert_eq!(f.request_id, 10);
            let tok: StreamToken = cbor::from_slice(&f.body).unwrap();
            assert_eq!(tok.seq, next_seq);
            assert_eq!(tok.data, StreamData::Text(expected.into()));
            delivered_bytes += expected.len() as u64;
            next_seq += 1;
        }
        // Abrupt disconnect from endpoint A after receiving seq 0 and seq 1.
        drop(client_a);
        server_a.await.unwrap();

        let resume = StreamResumeToken {
            request_id: 10,
            next_seq,
            byte_offset: delivered_bytes,
        };

        // Endpoint B (migrated address): resumes exact seq=2, offset=12, then
        // handles cooperative STREAM_CANCEL with reason code.
        let resume_for_b = resume.clone();
        let server_b = tokio::spawn(async move {
            let (mut sock, _) = listener_b.accept().await.unwrap();
            let mut ctrl = NativeStreamController::new(1024, 8);
            let rs = ctrl
                .resume_stream(&resume_for_b, 5, &sample_start())
                .unwrap();
            write_frame(&mut sock, &rs, MAX_FRAME, false).await.unwrap();

            ctrl.enqueue_token(10, StreamData::Text("bulk-2".into()), None)
                .unwrap();
            ctrl.enqueue_token(10, StreamData::Text("dropped-after-cancel".into()), None)
                .unwrap();

            let f2 = ctrl.poll_next_frame().unwrap().unwrap();
            write_frame(&mut sock, &f2, MAX_FRAME, false).await.unwrap();

            // Receive consumer STREAM_CANCEL frame over the migrated socket.
            let cancel_frame = read_frame(&mut sock, MAX_FRAME).await.unwrap().unwrap();
            assert_eq!(cancel_frame.frame_type, FrameType::StreamCancel);
            let cancel_body: StreamCancel = cbor::from_slice(&cancel_frame.body).unwrap();
            assert_eq!(
                cancel_body.reason.as_deref(),
                Some("migrated-consumer-cancel")
            );
            let end = ctrl.cancel(10, &cancel_body).unwrap();
            write_frame(&mut sock, &end, MAX_FRAME, false)
                .await
                .unwrap();
            assert!(ctrl.poll_next_frame().unwrap().is_none());
        });

        let mut client_b = TcpStream::connect(addr_b).await.unwrap();
        let resumed_start = read_frame(&mut client_b, MAX_FRAME).await.unwrap().unwrap();
        assert_eq!(resumed_start.frame_type, FrameType::StreamStart);
        let f2 = read_frame(&mut client_b, MAX_FRAME).await.unwrap().unwrap();
        let t2: StreamToken = cbor::from_slice(&f2.body).unwrap();
        assert_eq!(t2.seq, 2);
        assert_eq!(t2.data, StreamData::Text("bulk-2".into()));

        // Send cooperative cancel with reason code and verify STREAM_END(Cancelled).
        let cancel_frame = Frame {
            frame_type: FrameType::StreamCancel,
            request_id: 10,
            body: cbor::to_vec(&StreamCancel {
                reason: Some("migrated-consumer-cancel".into()),
            })
            .unwrap(),
        };
        write_frame(&mut client_b, &cancel_frame, MAX_FRAME, false)
            .await
            .unwrap();
        let end_frame = read_frame(&mut client_b, MAX_FRAME).await.unwrap().unwrap();
        assert_eq!(end_frame.frame_type, FrameType::StreamEnd);
        let end: StreamEnd = cbor::from_slice(&end_frame.body).unwrap();
        assert_eq!(end.reason, StreamEndReason::Cancelled);

        server_b.await.unwrap();
    }
}
