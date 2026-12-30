Welcome to join the YASA open-source community!

The detailed Chinese version can be found [here](https://www.yuque.com/u22090306/bebf6g/rgm1xmoa38wlfxzc).

There are many ways to contribute to the community, and each contribution is valued by the community. You can do it through:
- Code contribution
- Participate in discussions and share ideas
- Document repair/verification
- Issue Fix
- Security issue disclosure
  
We sincerely welcome you to become a member of the YASA community and progress together with the community developers.

# Participate in Code Contribution

If you wish to contribute to the detection checker or enhance the analysis capabilities of YASA, please refer to the following process:

- Firstly, you need to develop the local YASA code. During the development process, you must adhere to the ["YASA Code Standards"](https://www.yuque.com/u22090306/bebf6g/xi7ovzalukpgbkra).
- Your function or change has been tested locally and meets the expected results.
- Next, conduct the verification of the regression testing capability of YASA. Refer to ["YASA Automated Regression Testing"](https://www.yuque.com/u22090306/bebf6g/zd5xmfpzhlt4wsho) for details. Ensure that it does not affect the existing capabilities.
- Submit your changes as a pull request through a fork. The maintainers and owners of the community will review them, and once approved, they will be merged.

## Checking built-in checker registrations

Run `npm run check:checkers` after editing the catalogs in `resource/checker`.
The command checks that both catalogs are non-empty arrays, IDs are unique,
each checker path points to a file under `src`, and each pack references
registered checkers at most once. A checker can belong to multiple packs.
It prints file names and zero-based indexes for invalid entries and exits
with status 1 if any check fails. It does not load checker code or start a scan.
