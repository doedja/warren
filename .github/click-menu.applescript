on run labels
	set picture to ""
	if (count of labels) > 1 and item 1 of labels is "--picture" then
		set picture to item 2 of labels
		if (count of labels) > 2 then
			set labels to items 3 thru -1 of labels
		else
			set labels to {}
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
			set total to count of labels
			repeat with n from 1 to total
				set theItem to menu item (item n of labels) of theMenu
				if n < total or picture is not "" then
					click theItem
					delay 1
					set theMenu to menu 1 of theItem
				else
					click theItem
				end if
			end repeat
		end tell
		if picture is not "" then
			do shell script "screencapture -x " & quoted form of picture
			key code 53
			key code 53
		end if
	end tell
end run
