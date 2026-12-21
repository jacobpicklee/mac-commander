package jsbundle

import "testing"

func TestMinify(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"const a = 1; // note\nlet b = a - -1;\n", "const a=1;\nlet b=a- -1;\n"},
		{"/* head\n */\nx = y + +z;\n\n\n", "x=y+ +z;\n"},
		{"return /a b/.test(s) ? 'x // y' : \"q /* r */\";", "return/a b/.test(s)?'x // y':\"q /* r */\";\n"},
		{"s.replace(/[/ ]+/g, \" \"); a = b / c / d;", "s.replace(/[/ ]+/g,\" \");a=b/c/d;\n"},
		{"f(x) / 2; typeof x === `a ${ y + \"}\" } b`;", "f(x)/2;typeof x===`a ${ y + \"}\" } b`;\n"},
		{"if (a) {\n  b();\n}\nelse if (c) d = e in f;", "if(a){\nb();\n}\nelse if(c)d=e in f;\n"},
		{"n = 1 .toString(); m = a++ + b; o = x / /re/;", "n=1 .toString();m=a++ +b;o=x/ /re/;\n"},
	} {
		got, err := Minify(c.in)
		if err != nil || got != c.want {
			t.Errorf("Minify(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"'abc", "/* x", "`a"} {
		if _, err := Minify(bad); err == nil {
			t.Errorf("Minify(%q): want an error", bad)
		}
	}
}

// The output is stable: minifying it again changes nothing.
func TestIdempotent(t *testing.T) {
	b, err := Build("../src")
	if err != nil {
		t.Fatal(err)
	}
	again, err := Minify(string(b))
	if err != nil || again != string(b) {
		t.Fatalf("not idempotent (err %v)", err)
	}
}
