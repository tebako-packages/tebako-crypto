#!/usr/bin/env ruby
# frozen_string_literal: true

# pins.rb — read Tebakofile's signing/sbom blocks (and the tools pin) and
# emit KEY=VALUE lines for $GITHUB_ENV. The workflows carry NO version or
# digest literals — every value flows from the recipe (the metanorma#168
# feedstock template shape).
#
#   ruby tools/pins.rb <tool-platform> [--env]
#
# <tool-platform> is the tebako release asset platform (linux-gnu-x86_64,
# macos-arm64). The tools' per-asset digests are consumed by tools/lib/
# tpkg.rb from Tebakofile directly; this tool emits the publish job's
# signing + SBOM smoke surface.

require "yaml"

def die(msg)
  warn "pins.rb: #{msg}"
  exit 64
end

root = File.expand_path("..", __dir__)
recipe = YAML.load_file(File.join(root, "Tebakofile"))
tools = recipe.fetch("tools")

pairs = {
  "TEBAKO_RELEASE" => tools.fetch("release"),
  "PKG_NAME" => recipe.fetch("name"),
  "PKG_VERSION" => recipe.dig("upstream", "version") ||
                   die("Tebakofile upstream.version missing"),
  # Signing (spec 09 §9 — opt-in via the recipe's signing: block): the
  # tamatebako root's PRIMARY keyid (low 64). Empty when the recipe
  # declares no signing (unsigned stays first-class, loudly).
  "SIGNING_KEYID" => recipe.dig("signing", "keyid").to_s,
  "PQC_SIGNING_KEYID" => recipe.dig("signing", "pqc_keyid").to_s,
}

platform = ARGV.find { |a| !a.start_with?("--") } or
  die "usage: pins.rb <tool-platform> [--env]"

# The SBOM smoke tool (recipe sbom.osv_scanner — the publish job's
# report-only osv-scanner parse proof). The upstream release names assets
# by GOOS_GOARCH; the map covers the POSIX tool platforms (the publish
# job runs linux-gnu-x86_64). Other platforms never consume the smoke —
# the keys stay unemitted there, never a failure. Absent block = the
# smoke skips loudly, never a guess.
if (osv = recipe.dig("sbom", "osv_scanner"))
  goos_arch = {
    "macos-arm64" => "darwin_arm64", "macos-x86_64" => "darwin_amd64",
    "linux-gnu-x86_64" => "linux_amd64", "linux-gnu-arm64" => "linux_arm64",
  }[platform]
  if goos_arch
    pairs["OSV_SCANNER_REPO"] = osv.fetch("repo")
    pairs["OSV_SCANNER_VERSION"] = osv.fetch("version")
    pairs["OSV_SCANNER_ASSET"] = "osv-scanner_#{goos_arch}"
    pairs["OSV_SCANNER_SHA256"] = osv.dig("sha256", platform) or
      die "Tebakofile: no sbom.osv_scanner.sha256.#{platform} pin"
  end
end

if ARGV.include?("--env")
  pairs.each { |k, v| puts "#{k}=#{v}" }
else
  pairs.each { |k, v| puts "export #{k}='#{v.to_s.gsub("'", "'\\\\''")}'" }
end
