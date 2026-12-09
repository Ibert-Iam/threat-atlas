# typed: strict
# frozen_string_literal: true

cask "threat-atlas" do
  version "0.8.1"
  sha256 "ab97a48619c58c4771ed32e6d9a788448769b1f421248228e386a8b2e42fb385"

  url "https://github.com/Ibert-Iam/threat-atlas/releases/download/v#{version}/ThreatAtlas-macOS-signed.zip"
  name "Threat Atlas SOC screensaver"
  desc "SOC-style live world map screensaver of GreyNoise attack observations"
  homepage "https://ibert.se/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  screen_saver "ThreatAtlasSOC.saver"
end
