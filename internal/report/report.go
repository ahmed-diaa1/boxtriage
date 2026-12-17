// Package report renders a manifest as text a person reads. Two languages:
// English and Egyptian Arabic. The Arabic rendering translates the headings,
// the status words and the labels. The evidence lines stay in the language the
// tool that produced them wrote in, because translating captured output would
// be inventing it.
package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/ahmed-diaa1/boxtriage/internal/bundle"
)

var order = []string{"attention", "review", "ok", "skipped", "error"}

var arabicStatus = map[string]string{
	"attention": "محتاج نظر",
	"review":    "للمراجعة",
	"ok":        "سليم",
	"skipped":   "متخطى",
	"error":     "خطأ",
}

// Render draws the report for a freshly collected manifest.
func Render(m *bundle.Manifest, lang string) string {
	if isArabic(lang) {
		return renderArabic(m)
	}
	return renderEnglish(m)
}

func isArabic(lang string) bool {
	l := strings.ToLower(strings.TrimSpace(lang))
	return l == "ar" || l == "ar-eg" || strings.HasPrefix(l, "ar")
}

func renderEnglish(m *bundle.Manifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "boxtriage %s\n", m.Version)
	fmt.Fprintf(&b, "host      %s  %s  kernel %s\n", m.Host.Hostname, m.Host.Distro, m.Host.Kernel)
	fmt.Fprintf(&b, "user      %s  euid %d\n", m.Host.User, m.Host.EUID)
	fmt.Fprintf(&b, "collected %s in %s\n", m.Started.UTC().Format("2006-01-02 15:04:05 UTC"), roundDuration(m.Duration()))
	counts := m.CountByStatus()
	b.WriteString(fmt.Sprintf("\n%d checks", len(m.Checks)))
	for _, s := range order {
		if counts[s] > 0 {
			fmt.Fprintf(&b, "  %d %s", counts[s], s)
		}
	}
	b.WriteString("\n")

	for _, s := range order {
		var group []bundle.CheckEntry
		for _, c := range m.Checks {
			if c.Status == s {
				group = append(group, c)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", s)
		for _, c := range group {
			fmt.Fprintf(&b, "  %-12s %s\n", c.ID, c.Title)
			if c.Reason != "" {
				fmt.Fprintf(&b, "  %-12s   reason: %s\n", "", c.Reason)
			}
			if s == "attention" || s == "review" {
				for _, f := range c.Findings {
					fmt.Fprintf(&b, "  %-12s   %s\n", "", f)
				}
			}
		}
	}
	fmt.Fprintf(&b, "\nfiles     %d raw files under raw/<check id>/\n", len(m.Files))
	return b.String()
}

func renderArabic(m *bundle.Manifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "تقرير boxtriage\n")
	fmt.Fprintf(&b, "النسخة: %s\n", m.Version)
	fmt.Fprintf(&b, "الجهاز: %s\n", m.Host.Hostname)
	fmt.Fprintf(&b, "النظام: %s\n", m.Host.Distro)
	fmt.Fprintf(&b, "النواة: %s\n", m.Host.Kernel)
	fmt.Fprintf(&b, "المستخدم: %s\n", m.Host.User)
	fmt.Fprintf(&b, "مستوى الصلاحية: %d\n", m.Host.EUID)
	fmt.Fprintf(&b, "بدأ الجمع: %s\n", m.Started.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "انتهى الجمع: %s\n", m.Finished.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "المدة: %s\n", roundDuration(m.Duration()))
	fmt.Fprintf(&b, "عدد الفحوصات: %d\n", len(m.Checks))

	counts := m.CountByStatus()
	b.WriteString("\nالنتيجة\n")
	for _, s := range order {
		if counts[s] > 0 {
			fmt.Fprintf(&b, "%s: %d\n", arabicStatus[s], counts[s])
		}
	}

	for _, s := range order {
		var group []bundle.CheckEntry
		for _, c := range m.Checks {
			if c.Status == s {
				group = append(group, c)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", arabicStatus[s])
		for _, c := range group {
			fmt.Fprintf(&b, "الفحص: %s\n", c.ID)
			if c.Reason != "" {
				fmt.Fprintf(&b, "السبب: %s\n", c.Reason)
			}
			if s == "attention" || s == "review" {
				fmt.Fprintf(&b, "التفاصيل:\n")
				for _, f := range c.Findings {
					fmt.Fprintf(&b, "  %s\n", f)
				}
			}
			b.WriteString("\n")
		}
	}
	fmt.Fprintf(&b, "عدد الملفات: %d\n", len(m.Files))
	fmt.Fprintf(&b, "مكانها: raw/<check id>/\n")
	return b.String()
}

// RenderVerify draws the answer to "is this bundle intact".
func RenderVerify(v *bundle.VerifyReport, lang string) string {
	if isArabic(lang) {
		return verifyArabic(v)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "bundle    %s\n", v.Path)
	fmt.Fprintf(&b, "tool      %s %s\n", v.Tool, v.Version)
	fmt.Fprintf(&b, "host      %s\n", v.Host)
	fmt.Fprintf(&b, "collected %s to %s\n",
		v.Started.UTC().Format("2006-01-02 15:04:05 UTC"),
		v.Finished.UTC().Format("2006-01-02 15:04:05 UTC"))
	if v.ManifestOK {
		fmt.Fprintf(&b, "manifest  sha256 %s  matches the hash recorded beside it\n", v.ManifestSHA256)
	} else {
		fmt.Fprintf(&b, "manifest  sha256 %s  DOES NOT MATCH\n", v.ManifestSHA256)
		fmt.Fprintf(&b, "          %s\n", v.ManifestNote)
	}
	fmt.Fprintf(&b, "files     %d listed  %d verified  %d missing  %d added  %d changed\n",
		v.FilesListed, v.FilesVerified, len(v.Missing), len(v.Extra), len(v.Changed))
	if len(v.Missing) > 0 {
		b.WriteString("\nmissing\n")
		for _, p := range v.Missing {
			fmt.Fprintf(&b, "  %s\n", p)
		}
	}
	if len(v.Extra) > 0 {
		b.WriteString("\nadded\n")
		for _, p := range v.Extra {
			fmt.Fprintf(&b, "  %s\n", p)
		}
	}
	if len(v.Changed) > 0 {
		b.WriteString("\nchanged\n")
		for _, c := range v.Changed {
			fmt.Fprintf(&b, "  %s\n    recorded %s\n    found    %s\n", c.Path, c.Want, c.Got)
		}
	}
	b.WriteString("\n")
	if v.OK {
		b.WriteString("result    intact: every file matches the hash recorded when it was collected\n")
	} else {
		b.WriteString("result    NOT intact: this bundle is not the one that was collected\n")
	}
	return b.String()
}

func verifyArabic(v *bundle.VerifyReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "التحقق من الحزمة\n")
	fmt.Fprintf(&b, "الملف: %s\n", v.Path)
	fmt.Fprintf(&b, "الأداة: %s %s\n", v.Tool, v.Version)
	fmt.Fprintf(&b, "الجهاز: %s\n", v.Host)
	fmt.Fprintf(&b, "وقت الجمع: %s\n", v.Started.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "بصمة البيان: %s\n", v.ManifestSHA256)
	if v.ManifestOK {
		fmt.Fprintf(&b, "حالة البيان: مطابق للبصمة المسجلة جنبه\n")
	} else {
		fmt.Fprintf(&b, "حالة البيان: غير مطابق\n")
		fmt.Fprintf(&b, "السبب: %s\n", v.ManifestNote)
	}
	fmt.Fprintf(&b, "الملفات: %d مسجل\n", v.FilesListed)
	fmt.Fprintf(&b, "الملفات المطابقة: %d\n", v.FilesVerified)
	fmt.Fprintf(&b, "الملفات الناقصة: %d\n", len(v.Missing))
	fmt.Fprintf(&b, "الملفات المضافة: %d\n", len(v.Extra))
	fmt.Fprintf(&b, "الملفات المتغيرة: %d\n", len(v.Changed))
	for _, p := range v.Missing {
		fmt.Fprintf(&b, "ناقص: %s\n", p)
	}
	for _, p := range v.Extra {
		fmt.Fprintf(&b, "مضاف: %s\n", p)
	}
	for _, c := range v.Changed {
		fmt.Fprintf(&b, "متغير: %s\n", c.Path)
		fmt.Fprintf(&b, "المسجل: %s\n", c.Want)
		fmt.Fprintf(&b, "الموجود: %s\n", c.Got)
	}
	b.WriteString("\n")
	if v.OK {
		b.WriteString("النتيجة: الحزمة سليمة و كل ملف مطابق للبصمة اللي اتسجلت وقت الجمع\n")
	} else {
		b.WriteString("النتيجة: الحزمة مش سليمة و ده مش نفس اللي اتجمع\n")
	}
	return b.String()
}

func roundDuration(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d
	}
	return d.Round(time.Millisecond)
}
