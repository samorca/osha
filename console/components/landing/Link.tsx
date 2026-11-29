import {
  Link as RouterLink,
  type LinkProps as RouterLinkProps,
} from "react-router-dom";

type LandingLinkProps = Omit<RouterLinkProps, "to"> & {
  href: RouterLinkProps["to"];
};

export default function Link({
  href,
  ...props
}: LandingLinkProps) {
  return (
    <RouterLink
      to={href}
      {...props}
    />
  );
}
