"use client";

/**
 * Floating help assistant (bottom-right). Explains the product in plain
 * English. The backend decides the model pair (primary + fallback) and
 * enforces the ai:use permission; this widget only renders the conversation.
 * Viewers get an explanation instead of an input, matching backend rights.
 */

import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { usePathname } from "next/navigation";

import { request } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { errorMessage } from "@/lib/hooks";

interface ChatLine {
  role: "user" | "assistant";
  content: string;
}

interface ChatResponse {
  answer: string;
  model: string;
  fallback_used: boolean;
  advisory?: boolean;
}

const WELCOME: ChatLine = {
  role: "assistant",
  content:
    "Hi! I can explain this system in plain words — what each page does, what the warnings mean, and what to click next. What would you like to know?",
};

export function ChatWidget() {
  const { user } = useAuth();
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const [lines, setLines] = useState<ChatLine[]>([WELCOME]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const canChat = user?.role === "admin" || user?.role === "analyst";

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [lines, open, busy]);

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const message = draft.trim();
    if (!message || busy) return;
    setDraft("");
    setError(null);
    const history = lines.slice(-6);
    setLines((prev) => [...prev, { role: "user", content: message }]);
    setBusy(true);
    try {
      const reply = await request<ChatResponse>("/api/v1/ai/chat", {
        method: "POST",
        body: { message, page: pathname, messages: history },
      });
      setLines((prev) => [
        ...prev,
        {
          role: "assistant",
          content: `${reply.answer}${reply.fallback_used ? "\n(answer from fallback helper)" : ""}`,
        },
      ]);
    } catch (caught) {
      setError(errorMessage(caught));
      setLines((prev) => [
        ...prev,
        {
          role: "assistant",
          content: "I could not answer just now. Please try again in a moment.",
        },
      ]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {open ? (
        <section className="chat-panel" aria-label="Help assistant">
          <header className="chat-header">
            <div>
              <strong>TECXE Helper</strong>
              <span className="chat-subtitle">Plain-English help</span>
            </div>
            <button
              type="button"
              className="button button-ghost button-small"
              aria-label="Close help assistant"
              onClick={() => setOpen(false)}
            >
              Close
            </button>
          </header>

          <div className="chat-body" ref={scrollRef}>
            {lines.map((line, index) => (
              <div key={index} className={`chat-line chat-line-${line.role}`}>
                <p>{line.content}</p>
              </div>
            ))}
            {busy ? <p className="muted-text">Thinking…</p> : null}
            {error ? <div className="banner banner-error">{error}</div> : null}
          </div>

          {canChat ? (
            <form className="chat-form" onSubmit={send}>
              <input
                className="input"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder="Ask in simple words, e.g. “What is an endpoint?”"
                aria-label="Ask the help assistant"
                disabled={busy}
              />
              <button type="submit" className="button button-primary" disabled={busy || !draft.trim()}>
                Send
              </button>
            </form>
          ) : (
            <p className="chat-viewer-note">
              The chat helper is for administrators and analysts. As a viewer you can read every
              page, and the Guide explains who does what.
            </p>
          )}
          <p className="chat-disclaimer">Advice only — it never changes anything on a computer.</p>
        </section>
      ) : null}

      <button
        type="button"
        className="chat-fab"
        aria-label={open ? "Close help assistant" : "Open help assistant"}
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        ?
      </button>
    </>
  );
}
