import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ActionButton, StatusBadge } from "./index";

describe("accessible UI primitives", () => {
  it("activates the React Aria button from the keyboard", async () => {
    const user = userEvent.setup();
    const onPress = vi.fn();
    render(<ActionButton onPress={onPress}>Review asset</ActionButton>);
    const button = screen.getByRole("button", { name: "Review asset" });
    button.focus();
    await user.keyboard("{Enter}");
    expect(onPress).toHaveBeenCalledOnce();
  });

  it("communicates status with text and symbol rather than color alone", () => {
    render(<StatusBadge status="GRAY" />);
    expect(screen.getByLabelText("GRAY: Review needed")).toHaveTextContent("GRAY");
    expect(screen.getByLabelText("GRAY: Review needed")).toHaveTextContent("Review needed");
  });
});
