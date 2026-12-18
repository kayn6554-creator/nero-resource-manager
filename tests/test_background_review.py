import subprocess
import unittest
from unittest import mock

import background_review as review


class BackgroundReviewTests(unittest.TestCase):
    def row(self, pid, parent, *, sid=123, uid=1000):
        return {"pid": pid, "ppid": parent, "uid": uid, "sid": sid, "state": "S", "ticks": pid}

    def task(self, pid=22, **changes):
        return {"id": str(pid), "pid": pid, "started": 100, "rss": 200 * 1024**2,
                "gpu": [], "ports": [], **changes}

    def test_old_orphan_is_reviewed_without_ai_attribution(self):
        process = self.row(22, 1)
        info = review.describe([process], [self.task()], {}, 1000, 2000)["22"]
        self.assertIn("当前父进程为 PID 1", info["background_reasons"])
        self.assertIn("RSS 至少 128 MiB", info["background_reasons"])
        self.assertNotIn("ai_origin", info)
        self.assertEqual(review.describe([process], [self.task()], {}, 1000, 110)["22"]["background_reasons"], [])
        self.assertEqual(review.describe([process], [self.task(protected_candidate=True)], {}, 1000, 2000), {})

    def test_detached_tmux_is_context_and_linked_attached_pane_counts(self):
        pane = self.row(21, 20, sid=21)
        process = self.row(22, 21, sid=21)
        task = self.task()
        targets = {21: {("experiment:0.0", False)}}
        info = review.describe([process, pane], [task], targets, 1000, 2000)["22"]
        self.assertIn("所在 tmux 会话无已连接客户端", info["background_reasons"])
        self.assertEqual(info["tmux"], [{"target": "experiment:0.0", "attached": False}])
        targets[21].add(("shared:0.0", True))
        self.assertEqual(review.describe([process, pane], [task], targets, 1000, 2000)["22"]["background_reasons"], [])
        self.assertEqual(review.describe([process, pane], [task], targets, 1001, 2000)["22"]["tmux"], [])

    def test_deadline_defers_heuristics_but_not_an_audited_residual(self):
        task = self.task()
        info = {"background_reasons": ["sample"]}
        self.assertEqual(review.review_reasons(task, info, "活跃", {"deadline": 300}, 100), [])
        self.assertTrue(review.review_reasons(task, info, "异常残留", {"deadline": 300}, 100))
        self.assertEqual(review.review_reasons(task, info, "停止中", None, 100), [])
        self.assertEqual(review.review_reasons(task, info, "活跃", None, 100), ["sample"])

    def test_tmux_error_and_pane_validation_are_best_effort(self):
        stdout = "101\t0\t0\ttest\t1.2\n101\t1\t0\tlinked\t2.1\n104\t0\t1\tdead\t0.0\ninvalid\n"
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=stdout)):
            self.assertEqual(review.tmux_panes(), {101: {("test:1.2", False), ("linked:2.1", True)}})
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            self.assertEqual(review.tmux_panes(), {})
