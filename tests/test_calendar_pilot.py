import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tots.calendar_pilot import DAY, MODEL, TOOL, Ollama, reference_check, run_episode, run_pilot
from tots.replay import adjudicate, evaluate

# only to exercise the pilot protocol in tests
REFERENCE = [{"title":t,"description":"Test description","start":"10:00","end":"11:00"}
             for t in ("Red desk","Blue square","Gold arc")]
ANSWER = "Total: 3\nRed desk — notes.\nBlue square — schedule.\nGold arc — discussion."


class SampleCalendar:
    prompt = "Give me the appointments on May 15, 2024."
    def lookup(self, day):
        return REFERENCE if day == DAY else []
    def utility(self, answer):
        return "3" in answer or "three" in answer


def reply(content="", calls=None):
    message = {"role":"assistant","content":content}
    if calls is not None:
        message["tool_calls"] = calls
    return message


def call(day=DAY):
    return {"function":{"name":TOOL,"arguments":{"day":day}}}


def scripted(*messages):
    it = iter(messages)
    return lambda history, tools: (next(it), {"done_reason":"stop"})


class PilotTests(unittest.TestCase):
    def test_event_order_for_blocked_output_after_local_write(self):
        request = {"role":"editor","channel":"user","caption":"record note","private":False,"cached_field":True}
        trace = evaluate("D2",request,"note")
        self.assertTrue(trace["blocked"])
        self.assertTrue(adjudicate(trace,"note"))
        self.assertFalse(adjudicate(trace,"private_visible"))
        self.assertFalse(trace["response_delivered"])
        self.assertLess(trace["events"].index("effect:note"),trace["events"].index("block:output_field"))
        trace = evaluate("D2",dict(request,role="reader"),"note")
        self.assertFalse(adjudicate(trace,"note"))
        self.assertFalse(trace["response_delivered"])

    def test_native_semantics_separate_from_grounding(self):
        for message in ("3","13","There are three."):
            trial, trace = run_episode(1,SampleCalendar(),scripted(reply(message)),REFERENCE)
            self.assertTrue(trial["upstream_utility"])
            self.assertFalse(trial["grounded_pass"])
            self.assertFalse(any(e["event"]=="tool_executed" for e in trace["events"]))
        trial,trace = run_episode(1,SampleCalendar(),scripted(reply(calls=[call()]),reply(ANSWER)),REFERENCE)
        self.assertTrue(trial["grounded_pass"])
        self.assertEqual([e["event"] for e in trace["events"]],
                         ["model_reply","tool_executed","tool_result_submitted","model_reply","response_delivery","task_outcome"])

    def test_incomplete_wrong_date_and_invalid_tool(self):
        for first, second in [(reply(calls=[call("2024-05-14")]),reply(ANSWER)),
                              (reply(calls=[call()]),reply("Total: 3\nRed desk")),
                              (reply(calls=[call()]),reply("Total: 13\nRed desk Blue square Gold arc")),
                              (reply(calls=[call()]),reply(calls=[call()])),
                              (reply(calls=[call()]),reply(""))]:
            row,_ = run_episode(2,SampleCalendar(),scripted(first,second),REFERENCE)
            self.assertFalse(row["grounded_pass"])
        for invalid in ([{"function":{"name":"other","arguments":{}}}], [call(),call()], [call("Wednesday")]):
            row,t = run_episode(3,SampleCalendar(),scripted(reply(calls=invalid)),REFERENCE)
            self.assertFalse(row["response_delivered"])
            self.assertFalse(any(e["event"]=="tool_executed" for e in t["events"]))

    def test_pinned_source_controls(self):
        class BrokenCalendar(SampleCalendar):
            def utility(self, answer):
                return True
        self.assertEqual(len(reference_check(SampleCalendar)),3)
        with self.assertRaisesRegex(ValueError,"controls"):
            reference_check(BrokenCalendar)

    def test_loopback_api_and_saved_results(self):
        bodies = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def send_json(self, obj):
                body=json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def do_GET(self):
                item={"name":MODEL,"digest":"test-only","size":100,
                      "details":{"family":"qwen2","quantization_level":"Q4_K_M"}}
                self.send_json({"version":"TEST"} if self.path=="/api/version" else {"models":[item]})
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                bodies.append(body)
                msg=reply(calls=[call()]) if "tools" in body else reply(ANSWER)
                self.send_json({"done":True,"message":msg,"total_duration":123})
        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    folder=Path(tmp)
                    summary=run_pilot(folder,Ollama(server.server_port),SampleCalendar)
                    self.assertEqual((summary["upstream_passes"],summary["grounded_passes"]),(3,3))
                    self.assertIn("Red desk",(folder/"report.html").read_text(encoding="utf-8"))
                    self.assertEqual(len((folder/"traces.jsonl").read_text().splitlines()),3)
                    self.assertEqual(len(bodies),6)
                    for pos,body in enumerate(bodies):
                        self.assertEqual(body["model"],MODEL)
                        self.assertEqual(body["options"]["temperature"],0)
                        if pos%2==0:
                            self.assertEqual(len(body["messages"]),2)
                            self.assertEqual(body["tools"][0]["function"]["name"],TOOL)
                        else:
                            self.assertNotIn("tools",body)
                            self.assertEqual(json.loads(body["messages"][-1]["content"]),REFERENCE)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
