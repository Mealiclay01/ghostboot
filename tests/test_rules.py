"""Rules that need no Proxmox host. Run: python3 -m unittest discover tests"""
import os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ghostboot as g

HUB, DIGEST = "registry-1.docker.io", "sha256:" + "a" * 64


class Images(unittest.TestCase):
    def test_names(self):
        self.assertEqual(g.image_name("nginx"), (HUB, "library/nginx", ""))
        self.assertEqual(g.image_name("a/b@" + DIGEST), (HUB, "a/b", DIGEST))
        self.assertEqual(g.image_name("ghcr.io/a/b/c:x"), ("ghcr.io", "a/b/c", "x"))
        for bad in ("evil.example/x", "localhost:5000/x", "Nginx", "a/../b", "x y"):
            with self.assertRaises(ValueError):
                g.image_name(bad)

    def test_only_named_images(self):
        gate = g.Gate("x", False, "nginx, a/b:1")
        self.assertTrue(gate.allowed(HUB, "library/nginx", "manifests", "any"))
        self.assertTrue(gate.allowed(HUB, "a/b", "manifests", "1"))
        for refused in ((HUB, "a/b", "manifests", "2"), (HUB, "library/nginx", "manifests", DIGEST),
                        (HUB, "library/nginx", "blobs", DIGEST), ("ghcr.io", "library/nginx", "manifests", "x")):
            self.assertFalse(gate.allowed(*refused))
        gate.known.add((HUB, "library/nginx", DIGEST))
        self.assertTrue(gate.allowed(HUB, "library/nginx", "blobs", DIGEST))
        self.assertFalse(gate.allowed(HUB, "a/b", "blobs", DIGEST))

    def test_packages_closed_by_default(self):
        with self.assertRaises(ValueError):
            g.Gate("x", False, "").open("http", "deb.debian.org", "/debian/dists/x")


class Packages(unittest.TestCase):
    def test_urls(self):
        self.assertTrue(g.package_url("deb.debian.org", "/debian/pool/main/n/nginx/nginx_1_all.deb"))
        for host, path in (("deb.debian.org.evil.example", "/debian/dists/x"), ("deb.debian.org", "/SECRET"),
                           ("deb.debian.org", "/debian/dists/../../x"), ("deb.debian.org", "/debian/dists/x?d=1")):
            self.assertFalse(g.package_url(host, path))


class Files(unittest.TestCase):
    """The clone's disk is untrusted, and we write to it as root."""

    def test_never_follows_links(self):
        root, outside = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.mkdir(root + "/etc")
        victim = os.path.join(outside, "victim")
        for path, text in ((victim, "safe"), (root + "/etc/ok", "a")):
            with open(path, "w") as f:
                f.write(text)
        os.symlink(outside, root + "/etc/dir")
        os.symlink(victim, root + "/etc/link")
        os.mkfifo(root + "/etc/pipe")
        self.assertTrue(g.write_inside(root, "/etc/ok", b"b"))
        self.assertTrue(g.write_inside(root, "/etc/new/x.conf", b"c", create=True))
        for path in ("/etc/dir/victim", "/etc/link", "/etc/pipe"):
            self.assertFalse(g.write_inside(root, path, b"x"))
        self.assertFalse(g.write_inside(root, "/etc/dir/new", b"x", create=True))
        self.assertEqual(os.listdir(outside), ["victim"])
        with open(victim) as f:
            self.assertEqual(f.read(), "safe")


class Timing(unittest.TestCase):
    def test_repeating_jobs(self):
        def seen(count, first, last):
            return {"count": count, "first_seconds": first, "last_seconds": last}
        self.assertTrue(g.only_timing(seen(3, 31, 71), seen(1, 65, 65), 75, 75))      # starts later
        self.assertFalse(g.only_timing(seen(3, 31, 71), seen(6, 31, 71), 75, 75))     # job doubled
        self.assertFalse(g.only_timing(seen(14, 9, 9.2), seen(28, 9, 9.3), 20, 20))   # burst doubled
        self.assertFalse(g.only_timing(seen(4, 10, 70), seen(1, 12, 12), 75, 75))     # stopped after one run


if __name__ == "__main__":
    unittest.main()
