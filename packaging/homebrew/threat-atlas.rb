# typed: strict
# frozen_string_literal: true

cask "threat-atlas" do
  version "0.10.0"
  sha256 "212e1829c8751148e64f4bf9c7279d8bc8dfb913bce5812788a6207d8b52fd72"

  url "https://github.com/Ibert-Iam/threat-atlas/releases/download/v#{version}/ThreatAtlas-macOS-signed.zip"
  name "Threat Atlas SOC screensaver"
  desc "SOC-style world-map screensaver of received GreyNoise observations"
  homepage "https://ibert.se/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  screen_saver "ThreatAtlasSOC.saver"
end
