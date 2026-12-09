package daemon

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/samsampour/panjereh/internal/api"
)

// listApps returns installed desktop applications (with the program
// name their .desktop file starts) and the names of running programs,
// for picking apps in split tunnelling.
func listApps() api.Apps {
	dirs := []string{
		"/usr/share/applications",
		"/usr/local/share/applications",
		"/var/lib/flatpak/exports/share/applications",
		"/var/lib/snapd/desktop/applications",
	}
	homes, _ := filepath.Glob("/home/*/.local/share/applications")
	dirs = append(dirs, homes...)
	seen := map[string]bool{}
	out := api.Apps{Desktop: []api.App{}, Running: []string{}}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.desktop"))
		for _, f := range files {
			a, ok := readDesktop(f)
			if !ok || seen[a.Name+"|"+a.Process] {
				continue
			}
			seen[a.Name+"|"+a.Process] = true
			out.Desktop = append(out.Desktop, a)
		}
	}
	sort.Slice(out.Desktop, func(i, j int) bool {
		return strings.ToLower(out.Desktop[i].Name) < strings.ToLower(out.Desktop[j].Name)
	})

	procs := map[string]bool{}
	entries, _ := os.ReadDir("/proc")
	self, _ := os.Executable()
	for _, e := range entries {
		if e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if err != nil || exe == self {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		procs[filepath.Base(exe)] = true
	}
	for p := range procs {
		out.Running = append(out.Running, p)
	}
	sort.Strings(out.Running)
	return out
}

func readDesktop(path string) (api.App, bool) {
	f, err := os.Open(path)
	if err != nil {
		return api.App{}, false
	}
	defer f.Close()
	var a api.App
	inEntry, hidden, isApp := false, false, false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			inEntry = line == "[Desktop Entry]"
			continue
		}
		if !inEntry {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "Name":
			a.Name = v
		case "Exec":
			a.Process = execName(v)
		case "Icon":
			a.Icon = v
		case "NoDisplay", "Hidden":
			hidden = hidden || v == "true"
		case "Type":
			isApp = v == "Application"
		}
	}
	return a, isApp && !hidden && a.Name != "" && a.Process != ""
}

// execName finds the program in an Exec= line ("env X=1 /usr/bin/foo %U"
// gives "foo"; "flatpak run org.x.App" gives "org.x.App").
func execName(v string) string {
	fields := strings.Fields(v)
	for i := 0; i < len(fields); i++ {
		f := strings.Trim(fields[i], `"`)
		switch {
		case f == "env" || strings.Contains(f, "=") && !strings.HasPrefix(f, "/"):
			continue
		case filepath.Base(f) == "flatpak":
			for j := i + 1; j < len(fields); j++ {
				if !strings.HasPrefix(fields[j], "-") && fields[j] != "run" {
					return fields[j]
				}
			}
			return ""
		case strings.HasPrefix(f, "%"):
			continue
		}
		return filepath.Base(f)
	}
	return ""
}
