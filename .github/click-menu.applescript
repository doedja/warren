on run wantedLabels
	set pictureFile to ""
	if (count of wantedLabels) > 1 and item 1 of wantedLabels is "--picture" then
		set pictureFile to item 2 of wantedLabels
		if (count of wantedLabels) > 2 then
			set wantedLabels to items 3 thru -1 of wantedLabels
		else
			set wantedLabels to {}
		end if
	end if
	tell application "System Events"
		tell process "warren"
			set theIcon to menu bar item 1 of menu bar -1
			-- It only answers once the menu closes.
			ignoring application responses
				click theIcon
			end ignoring
			delay 1
			set theMenu to menu 1 of theIcon
			set labelCount to count of wantedLabels
			repeat with n from 1 to labelCount
				set theItem to menu item (item n of wantedLabels) of theMenu
				if n < labelCount or pictureFile is not "" then
					click theItem
					delay 1
					set theMenu to menu 1 of theItem
				else
					click theItem
				end if
			end repeat
		end tell
		if pictureFile is not "" then
			do shell script "screencapture -x " & quoted form of pictureFile
			key code 53
			key code 53
		end if
	end tell
end run
