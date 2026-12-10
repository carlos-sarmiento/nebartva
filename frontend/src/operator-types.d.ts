import "@astryxdesign/core/theme";
import "@astryxdesign/core/Text";
// Core 0.7.7 supports these theme hooks but its CLI does not emit their types.
declare module "@astryxdesign/core/theme" {
  interface CustomTextTypes {
    fact: true;
    match: true;
  }
}
